package dev.sawabona.sdk;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Offline usage take-and-clear + replay + rebuffer protocol.
 *
 * <p>Two proofs, using the same Cache the Client writes through:
 * <ol>
 *   <li><b>reconnect</b>: usage buffered offline is replayed to the keyless
 *       endpoint on the next successful call — every buffered unit reaches the
 *       server EXACTLY once (asserted by the exact received sum) and the local
 *       buffer ends empty;</li>
 *   <li><b>token-refresh</b>: writing a fresh token (empty deltas) through
 *       {@link Cache#save} does NOT drop buffered deltas — they are merged.</li>
 * </ol>
 *
 * Standalone, single-JVM: uses the JDK's com.sun.net.httpserver — no native FFI
 * kernel is exercised (trackUsage never computes a proof).
 */
public final class UsageReplayTest {

    static int fails = 0;
    static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    // The deviceHash a Client derives from (slug + ":" + hostname).
    static String deviceHashFor(String slug) throws Exception {
        String host;
        try { host = InetAddress.getLocalHost().getHostName(); } catch (Exception e) { host = "unknown"; }
        return Crypto.sha256Hex((slug + ":" + host).getBytes(StandardCharsets.UTF_8));
    }

    public static void main(String[] args) throws Exception {
        reconnectReplayTest();
        tokenRefreshPreservesDeltasTest();
        idempotencyDedupOnDroppedResponseTest();
        tokenRefreshPreservesBufferedKeyTest();
        rebufferAfterTakeNeverMergesAcrossKeysTest();
        lostReplayInterleavedWithNewUsageTest();
        legacyShapeLoadsAsBucketsTest();

        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }

    /** Buffer offline usage, then a successful call replays every buffered unit
     *  exactly once (server receives the exact sum) and the buffer ends empty. */
    static void reconnectReplayTest() throws Exception {
        System.out.println("reconnectReplayTest:");
        AtomicLong receivedUnits = new AtomicLong(0);
        AtomicInteger receivedRequests = new AtomicInteger(0);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/licenses/usage", (HttpExchange ex) -> {
            byte[] req = ex.getRequestBody().readAllBytes();
            Object parsed = Json.parse(new String(req, StandardCharsets.UTF_8));
            long units = 0;
            if (parsed instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String,Object> m = (Map<String,Object>) parsed;
                units = Cache.asLong(m.get("units"), 0);
            }
            receivedUnits.addAndGet(units);
            receivedRequests.incrementAndGet();
            byte[] resp = "{\"status\":\"ok\"}".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, resp.length);
            ex.getResponseBody().write(resp);
            ex.close();
        });
        server.start();
        int port = server.getAddress().getPort();

        Path dir = Files.createTempDirectory("sawabona-java-c4-reconnect");
        try {
            String slug = "demo", lk = "USAGE-REPLAY-KEY";
            String deviceHash = deviceHashFor(slug);

            // Seed a valid cache entry with a token + buffered offline deltas.
            Cache cache = new Cache(dir.toString(), lk, deviceHash, 1_000_000);
            Map<String,Object> inner = new LinkedHashMap<>();
            inner.put("token", "seed.jwt.token");
            inner.put("features", new ArrayList<Object>());
            inner.put("expires_at", "");
            Map<String,Object> deltas = new LinkedHashMap<>();
            deltas.put("api_call", 5L);
            deltas.put("export", 3L);
            inner.put("usage_deltas", deltas);
            inner.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
            cache.save(inner);

            Client.Config cfg = new Client.Config();
            cfg.serverUrl = "http://127.0.0.1:" + port;
            cfg.allowInsecureHttp = true;
            cfg.licenseKey = lk;
            cfg.productSlug = slug;
            cfg.cacheDir = dir.toString();
            cfg.allowUnsignedFallback = true; // no pin needed for this offline-usage path
            Client c = new Client(cfg);

            // Live event of 1 unit. Before posting it, the 5+3 buffered units are
            // replayed. Total the server must see = 5 + 3 + 1 = 9.
            Client.Usage u = c.trackUsage("api_call", 1, null);
            check("ok".equals(u.status()), "live usage call succeeded (status ok)");
            check(receivedRequests.get() == 3,
                    "server got 3 requests (2 replayed + 1 live), got " + receivedRequests.get());
            check(receivedUnits.get() == 9,
                    "server received EXACTLY the buffered sum + live = 9, got " + receivedUnits.get());

            // Buffer must be empty: replay cleared it and the live event succeeded.
            Map<String,Object> after = cache.allBufferedDeltas();
            long remaining = -1;
            if (after != null && after.get("usage_deltas") instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String,Object> d = (Map<String,Object>) after.get("usage_deltas");
                remaining = d.size();
            }
            check(remaining == 0, "offline usage buffer is empty after replay, size=" + remaining);
        } finally {
            server.stop(0);
            deleteRecursive(dir);
        }
    }

    /** A fresh token (empty deltas) written through Cache.save must MERGE, not
     *  drop, previously buffered offline deltas. */
    static void tokenRefreshPreservesDeltasTest() throws Exception {
        System.out.println("tokenRefreshPreservesDeltasTest:");
        Path dir = Files.createTempDirectory("sawabona-java-c4-refresh");
        try {
            String slug = "demo", lk = "REFRESH-KEY";
            String deviceHash = deviceHashFor(slug);
            Cache cache = new Cache(dir.toString(), lk, deviceHash, 1_000_000);

            // Seed with buffered offline deltas.
            Map<String,Object> seed = new LinkedHashMap<>();
            seed.put("token", "old.token");
            seed.put("features", new ArrayList<Object>());
            seed.put("expires_at", "");
            Map<String,Object> deltas = new LinkedHashMap<>();
            deltas.put("api_call", 7L);
            seed.put("usage_deltas", deltas);
            seed.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
            cache.save(seed);

            // Simulate a token refresh: a fresh entry with NO deltas (as saveCache
            // writes). The prior buffered deltas must survive the overwrite.
            Map<String,Object> fresh = new LinkedHashMap<>();
            fresh.put("token", "new.refreshed.token");
            fresh.put("features", new ArrayList<Object>());
            fresh.put("expires_at", "");
            fresh.put("usage_deltas", new LinkedHashMap<String,Object>());
            fresh.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
            cache.save(fresh);

            Map<String,Object> after = cache.load();
            check(after != null && "new.refreshed.token".equals(after.get("token")),
                    "token was refreshed");
            long preserved = Cache.bufferedUnits(cache.allBufferedDeltas(), "api_call");
            check(preserved == 7, "token refresh preserved buffered deltas (api_call=7), got " + preserved);

            // And an overlapping delta on the fresh entry SUMS with the prior one.
            Map<String,Object> fresh2 = new LinkedHashMap<>();
            fresh2.put("token", "newer.token");
            fresh2.put("features", new ArrayList<Object>());
            fresh2.put("expires_at", "");
            Map<String,Object> d2 = new LinkedHashMap<>();
            d2.put("api_call", 2L);
            fresh2.put("usage_deltas", d2);
            fresh2.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
            cache.save(fresh2);

            Map<String,Object> after2 = cache.load();
            long summed = Cache.bufferedUnits(cache.allBufferedDeltas(), "api_call");
            check(summed == 9, "overlapping delta sums across refresh (7+2=9), got " + summed);
        } finally {
            deleteRecursive(dir);
        }
    }

    /**
     * Fault injection: the server COMMITS the increment but DROPS the response
     * (truncated body → client transport error) the first time it sees a fresh
     * idempotency key. Because the SDK re-buffers the taken delta under the SAME
     * key and retries, the second POST carries the same key and the server dedups
     * ({@code UNIQUE(license_id, idempotency_key)}) — so a buffered delta is
     * recorded EXACTLY ONCE across the lost-response retry, while distinct deltas
     * (the buffered one + each live event) carry DISTINCT keys and each records
     * once.
     */
    static void idempotencyDedupOnDroppedResponseTest() throws Exception {
        System.out.println("idempotencyDedupOnDroppedResponseTest:");

        // Server model of UNIQUE(license_id, idempotency_key): first sight of a
        // key commits its units; any later request with the same key returns the
        // original result WITHOUT re-incrementing. The response to the very first
        // COMMITTING request is dropped (truncated) to model a lost response.
        Map<String,Long> committedByKey = new ConcurrentHashMap<>();
        AtomicLong recordedTotal = new AtomicLong(0);
        AtomicInteger requests = new AtomicInteger(0);
        AtomicInteger drops = new AtomicInteger(0);
        Set<String> distinctKeys = ConcurrentHashMap.newKeySet();
        Map<String,Integer> sightings = new ConcurrentHashMap<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/licenses/usage", (HttpExchange ex) -> {
            byte[] req = ex.getRequestBody().readAllBytes();
            Object parsed = Json.parse(new String(req, StandardCharsets.UTF_8));
            long units = 0;
            String key = null;
            if (parsed instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String,Object> m = (Map<String,Object>) parsed;
                units = Cache.asLong(m.get("units"), 0);
                if (m.get("idempotency_key") instanceof String s) key = s;
            }
            requests.incrementAndGet();
            if (key != null) { distinctKeys.add(key); sightings.merge(key, 1, Integer::sum); }

            boolean firstSight = key == null || committedByKey.putIfAbsent(key, units) == null;
            if (firstSight) {
                recordedTotal.addAndGet(units);
                if (drops.get() == 0) {
                    // Commit stands, but drop the response: declare a body length
                    // and send nothing → the client's read fails → it re-buffers.
                    drops.incrementAndGet();
                    ex.sendResponseHeaders(200, 32);
                    ex.close();
                    return;
                }
            }
            byte[] resp = "{\"status\":\"ok\"}".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, resp.length);
            ex.getResponseBody().write(resp);
            ex.close();
        });
        server.start();
        int port = server.getAddress().getPort();

        Path dir = Files.createTempDirectory("sawabona-java-idem-dedup");
        try {
            String slug = "demo", lk = "IDEM-DEDUP-KEY";
            String deviceHash = deviceHashFor(slug);

            // Seed a valid token, then buffer a 5-unit offline delta THROUGH the
            // Cache so it gets a stable idempotency key at bucket creation.
            Cache cache = new Cache(dir.toString(), lk, deviceHash, 1_000_000);
            Map<String,Object> inner = new LinkedHashMap<>();
            inner.put("token", "seed.jwt.token");
            inner.put("features", new ArrayList<Object>());
            inner.put("expires_at", "");
            inner.put("usage_deltas", new LinkedHashMap<String,Object>());
            inner.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
            cache.save(inner);
            cache.bumpDelta("api_call", 5); // buffered bucket + its stable key

            Client.Config cfg = new Client.Config();
            cfg.serverUrl = "http://127.0.0.1:" + port;
            cfg.allowInsecureHttp = true;
            cfg.licenseKey = lk;
            cfg.productSlug = slug;
            cfg.cacheDir = dir.toString();
            cfg.allowUnsignedFallback = true;
            Client c = new Client(cfg);

            // Call 1: replay of the buffered 5 units commits server-side but its
            // response is dropped → re-buffered under the SAME key. The live
            // event (1 unit) commits normally.
            Client.Usage u1 = c.trackUsage("live_event", 1, null);
            check("ok".equals(u1.status()), "first live call ok (status=" + u1.status() + ")");
            check(drops.get() == 1, "server dropped exactly one response, drops=" + drops.get());

            // Call 2: replay retries the buffered 5 units under the SAME key →
            // server dedups (no re-increment). Second live event (1 unit) commits.
            Client.Usage u2 = c.trackUsage("live_event", 1, null);
            check("ok".equals(u2.status()), "second live call ok (status=" + u2.status() + ")");

            // The buffered 5 was recorded EXACTLY once despite the lost response
            // + retry; plus the two live 1-unit events → 5 + 1 + 1 = 7.
            check(recordedTotal.get() == 7,
                    "recorded EXACTLY once across retry: expected 7, got " + recordedTotal.get());

            // Distinct deltas → distinct keys: buffered bucket + 2 live events = 3
            // keys, yet 4 POSTs total (2 replay of the buffered key + 2 live).
            check(distinctKeys.size() == 3,
                    "3 distinct idempotency keys (buffered + 2 live), got " + distinctKeys.size());
            check(requests.get() == 4, "4 POSTs total (2 replay + 2 live), got " + requests.get());
            int repeated = 0;
            for (int n : sightings.values()) if (n > 1) repeated++;
            check(repeated == 1, "exactly one key was re-sent (the re-buffered bucket), got " + repeated);

            // Buffer drained: the deduped replay cleared it.
            Map<String,Object> after = cache.allBufferedDeltas();
            long remaining = -1;
            if (after != null && after.get("usage_deltas") instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String,Object> d = (Map<String,Object>) after.get("usage_deltas");
                remaining = d.size();
            }
            check(remaining == 0, "offline buffer empty after deduped replay, size=" + remaining);
        } finally {
            server.stop(0);
            deleteRecursive(dir);
        }
    }

    /** A token refresh (fresh token, empty deltas written through Cache.save)
     *  must preserve the buffered bucket's idempotency key VERBATIM, so the
     *  eventual replay still dedups server-side. */
    static void tokenRefreshPreservesBufferedKeyTest() throws Exception {
        System.out.println("tokenRefreshPreservesBufferedKeyTest:");
        Path dir = Files.createTempDirectory("sawabona-java-idem-refresh");
        try {
            String slug = "demo", lk = "IDEM-REFRESH-KEY";
            String deviceHash = deviceHashFor(slug);
            Cache cache = new Cache(dir.toString(), lk, deviceHash, 1_000_000);

            // Seed a token, then buffer a delta so a stable key is minted.
            Map<String,Object> seed = new LinkedHashMap<>();
            seed.put("token", "old.token");
            seed.put("features", new ArrayList<Object>());
            seed.put("expires_at", "");
            seed.put("usage_deltas", new LinkedHashMap<String,Object>());
            seed.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
            cache.save(seed);
            cache.bumpDelta("api_call", 4);

            String keyBefore = bufferedKey(cache, "api_call");
            check(keyBefore != null && !keyBefore.isEmpty(),
                    "a stable idempotency key was minted for the bucket");

            // Token refresh: fresh entry with NO deltas / NO keys (as saveCache writes).
            Map<String,Object> fresh = new LinkedHashMap<>();
            fresh.put("token", "new.refreshed.token");
            fresh.put("features", new ArrayList<Object>());
            fresh.put("expires_at", "");
            fresh.put("usage_deltas", new LinkedHashMap<String,Object>());
            fresh.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
            cache.save(fresh);

            Map<String,Object> after = cache.load();
            check(after != null && "new.refreshed.token".equals(after.get("token")), "token was refreshed");
            String keyAfter = bufferedKey(cache, "api_call");
            check(keyBefore.equals(keyAfter),
                    "buffered idempotency key preserved verbatim across refresh ("
                            + keyBefore + " -> " + keyAfter + ")");

            // And the delta quantity survived too.
            long qty = Cache.bufferedUnits(cache.allBufferedDeltas(), "api_call");
            check(qty == 4, "buffered quantity preserved across refresh (api_call=4), got " + qty);
        } finally {
            deleteRecursive(dir);
        }
    }

    // The key of the single bucket buffered for eventType (null unless exactly one).
    @SuppressWarnings("unchecked")
    static String bufferedKey(Cache cache, String eventType) {
        Map<String,Object> e = cache.allBufferedDeltas();
        if (e == null || !(e.get("usage_deltas") instanceof Map)) return null;
        Object l = ((Map<String,Object>) e.get("usage_deltas")).get(eventType);
        if (!(l instanceof List<?> list) || list.size() != 1) return null;
        Object k = ((Map<String,Object>) list.get(0)).get("idempotency_key");
        return (k instanceof String s) ? s : null;
    }

    static Map<String,Object> freshToken(String token) {
        Map<String,Object> inner = new LinkedHashMap<>();
        inner.put("token", token);
        inner.put("features", new ArrayList<Object>());
        inner.put("expires_at", "");
        inner.put("usage_deltas", new LinkedHashMap<String,Object>());
        inner.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
        return inner;
    }

    // {idempotency_key -> units} of the buckets taken for eventType.
    static Map<String,Long> byKey(Map<String,List<Cache.BufferedDelta>> taken, String eventType) {
        Map<String,Long> out = new LinkedHashMap<>();
        for (Cache.BufferedDelta b : taken.getOrDefault(eventType, List.of())) out.put(b.idempotencyKey(), b.quantity());
        return out;
    }

    /**
     * Ported from sawabona-sdk-ts/test/concurrent_replay.test.ts (cache level).
     * One bucket per event type meant a lost replay of key A, re-buffered after
     * new usage of the same event arrived under key B, merged into B's bucket:
     * A was dropped or charged twice. Each event type now holds a list.
     */
    static void rebufferAfterTakeNeverMergesAcrossKeysTest() throws Exception {
        System.out.println("rebufferAfterTakeNeverMergesAcrossKeysTest:");
        Path dir = Files.createTempDirectory("sawabona-java-creplay-cache");
        try {
            String slug = "demo", lk = "CREPLAY-CACHE-KEY";
            Cache cache = new Cache(dir.toString(), lk, deviceHashFor(slug), 1_000_000);
            cache.save(freshToken("t"));

            cache.rebufferDelta("api", 5, "A");
            Map<String,List<Cache.BufferedDelta>> taken = cache.takeUsageDeltas();
            check(taken.get("api") != null && taken.get("api").size() == 1
                    && taken.get("api").get(0).quantity() == 5
                    && "A".equals(taken.get("api").get(0).idempotencyKey()),
                    "take pulls out bucket A=5");

            // New usage of the same event arrives (key B) while A's replay is in flight.
            cache.rebufferDelta("api", 3, "B");
            // A's answer was lost: re-buffered verbatim.
            cache.rebufferDelta("api", 5, "A");

            Map<String,List<Cache.BufferedDelta>> after =
                    new Cache(dir.toString(), lk, deviceHashFor(slug), 1_000_000).takeUsageDeltas();
            check(after.get("api") != null && after.get("api").size() == 2, "two distinct buckets, no cross-key merge");
            check(byKey(after, "api").equals(Map.of("A", 5L, "B", 3L)),
                    "A stays 5 (not 8) and B stays 3, got " + byKey(after, "api"));
        } finally {
            deleteRecursive(dir);
        }
    }

    /**
     * Ported from sawabona-sdk-ts/test/concurrent_replay.test.ts (end to end).
     * The server commits key A and drops the answer while new usage of the same
     * event (key B) arrives. On the next flush A dedupes and B commits once:
     * never one POST of 8 units, never a double charge.
     */
    static void lostReplayInterleavedWithNewUsageTest() throws Exception {
        System.out.println("lostReplayInterleavedWithNewUsageTest:");
        Path dir = Files.createTempDirectory("sawabona-java-creplay-e2e");
        String slug = "demo", lk = "CREPLAY-E2E-KEY";
        String deviceHash = deviceHashFor(slug);
        Cache cache = new Cache(dir.toString(), lk, deviceHash, 1_000_000);
        cache.save(freshToken("t"));
        cache.rebufferDelta("api", 5, "A");

        Map<String,Long> recorded = new ConcurrentHashMap<>();
        List<String[]> commits = java.util.Collections.synchronizedList(new ArrayList<>());
        List<Long> bodies = java.util.Collections.synchronizedList(new ArrayList<>());
        java.util.concurrent.atomic.AtomicBoolean injectedB = new java.util.concurrent.atomic.AtomicBoolean(false);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/licenses/usage", (HttpExchange ex) -> {
            @SuppressWarnings("unchecked")
            Map<String,Object> m = (Map<String,Object>) Json.parse(
                    new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            long units = Cache.asLong(m.get("units"), 0);
            String key = String.valueOf(m.get("idempotency_key"));
            bodies.add(units);
            if (recorded.putIfAbsent(key, units) == null) {
                commits.add(new String[]{key, Long.toString(units)});
                if (key.equals("A") && injectedB.compareAndSet(false, true)) {
                    // New same-event usage lands while this POST is in flight,
                    // then the answer is lost after the commit.
                    new Cache(dir.toString(), lk, deviceHash, 1_000_000).rebufferDelta("api", 3, "B");
                    ex.sendResponseHeaders(200, 32);
                    ex.close();
                    return;
                }
            }
            byte[] resp = "{\"status\":\"ok\"}".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, resp.length);
            ex.getResponseBody().write(resp);
            ex.close();
        });
        server.start();
        try {
            Client.Config cfg = new Client.Config();
            cfg.serverUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            cfg.allowInsecureHttp = true;
            cfg.licenseKey = lk;
            cfg.productSlug = slug;
            cfg.cacheDir = dir.toString();
            cfg.allowUnsignedFallback = true;
            Client c = new Client(cfg);

            c.trackUsage("live", 1, null); // replays A: commits, B arrives, answer lost
            c.trackUsage("live", 1, null); // replays B (commits) and A (dedupes)

            check(bodies.stream().noneMatch(u -> u == 8), "no POST ever carried the merged 8 units");
            List<String> aCommits = new ArrayList<>(), bCommits = new ArrayList<>();
            synchronized (commits) {
                for (String[] cm : commits) {
                    if (cm[0].equals("A")) aCommits.add(cm[1]);
                    if (cm[0].equals("B")) bCommits.add(cm[1]);
                }
            }
            check(aCommits.equals(List.of("5")), "key A committed exactly once at 5, got " + aCommits);
            check(bCommits.equals(List.of("3")), "key B committed exactly once at 3, got " + bCommits);
            check(cache.takeUsageDeltas().isEmpty(), "buffer fully drained");
        } finally {
            server.stop(0);
            deleteRecursive(dir);
        }
    }

    /** An entry written by an earlier version — one quantity per event, keys in a
     *  parallel map — loads as one bucket per event, and quotas sum every bucket. */
    static void legacyShapeLoadsAsBucketsTest() throws Exception {
        System.out.println("legacyShapeLoadsAsBucketsTest:");
        Path dir = Files.createTempDirectory("sawabona-java-legacy-deltas");
        try {
            String slug = "demo", lk = "LEGACY-SHAPE-KEY";
            String deviceHash = deviceHashFor(slug);
            Map<String,Object> inner = freshToken("t");
            // The allowance is what the engine SIGNED. This file is
            // sealed with a key derivable on this machine, so the `quota` it
            // carries is the limited party's own writing — a generous one here,
            // which must decide nothing, against a signed limit of 10 that must.
            inner.put("quota", 1_000_000_000L);
            SignedEnvelopes mint = new SignedEnvelopes("ed25519-replay-test");
            String signedLicense = "33333333-3333-3333-3333-333333333333";
            inner.put("license_id", signedLicense);
            inner.put("signed_entitlement", mint.envelopeFor(signedLicense, slug, deviceHash, null,
                    SignedEnvelopes.limit("api_calls_month", 10L), lk));
            Map<String,Object> deltas = new LinkedHashMap<>();
            deltas.put("api_call", 7L);
            deltas.put("export", 2L);
            inner.put("usage_deltas", deltas);
            Map<String,Object> keys = new LinkedHashMap<>();
            keys.put("api_call", "legacy-key");
            inner.put("usage_delta_keys", keys);
            // Written the way the previous SDK sealed it, bypassing Cache.save.
            String data = Json.write(inner);
            byte[] seal = Crypto.sha256Hex(("cache:" + deviceHash).getBytes(StandardCharsets.UTF_8))
                    .getBytes(StandardCharsets.UTF_8);
            Map<String,Object> outer = new LinkedHashMap<>();
            outer.put("data", data);
            outer.put("mac", Crypto.hmacSha256Hex(seal, data.getBytes(StandardCharsets.UTF_8)));
            String keyHash = Crypto.sha256Hex(lk.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
            Files.write(dir.resolve("license_" + keyHash + ".json"), Json.write(outer).getBytes(StandardCharsets.UTF_8));

            Cache cache = new Cache(dir.toString(), lk, deviceHash, 1_000_000);
            check("legacy-key".equals(bufferedKey(cache, "api_call")), "legacy quantity keeps its key as one bucket");
            String exportKey = bufferedKey(cache, "export");
            check(exportKey != null && !exportKey.isEmpty(), "legacy quantity without a key gets a fresh one");

            Client.Config cfg = new Client.Config();
            cfg.serverUrl = "http://localhost:9/";
            cfg.allowInsecureHttp = true;
            cfg.licenseKey = lk;
            cfg.productSlug = slug;
            cfg.cacheDir = dir.toString();
            cfg.trustedKeys = mint.pins();
            Client c = new Client(cfg);

            // New usage under another key stays apart from the converted bucket.
            cache.rebufferDelta("api_call", 2, "new-key");
            check(!c.checkQuota("api_call", 2), "the signed limit sums every bucket: 7 + 2 + 2 > 10 is refused");
            check(c.checkQuota("api_call", 1), "the signed limit sums every bucket: 7 + 2 + 1 <= 10 is allowed");
            // "api_calls" is the same signed allowance as "api_call": a bucket
            // under the other spelling counts, whichever spelling asks.
            cache.rebufferDelta("api_calls", 1, "alias-key");
            check(!c.checkQuota("api_call", 1), "a bucket under the alias counts: 7 + 2 + 1 + 1 > 10 is refused");
            check(!c.checkQuota("api_calls", 1), "and the alias spelling sees the same sum");
            check(c.checkQuota("api_calls", 0), "the alias spelling reads the same signed limit");

            Map<String,List<Cache.BufferedDelta>> taken = cache.takeUsageDeltas();
            check(byKey(taken, "api_call").equals(Map.of("legacy-key", 7L, "new-key", 2L)),
                    "converted and new buckets replay separately, got " + byKey(taken, "api_call"));
            check(byKey(taken, "api_calls").equals(Map.of("alias-key", 1L)),
                    "the alias bucket keeps its own spelling and key, got " + byKey(taken, "api_calls"));
        } finally {
            deleteRecursive(dir);
        }
    }

    static void deleteRecursive(Path dir) {
        try {
            if (!Files.exists(dir)) return;
            Files.walk(dir)
                    .sorted((a, b) -> b.getNameCount() - a.getNameCount())
                    .forEach(p -> { try { Files.deleteIfExists(p); } catch (IOException ignore) { } });
        } catch (IOException ignore) { }
    }
}
