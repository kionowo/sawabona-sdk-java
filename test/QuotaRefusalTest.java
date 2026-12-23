package dev.sawabona.sdk;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/**
 * A quota refusal (429, reason "quota_exhausted") retires a buffered event: it
 * can never be counted in its period, and after the reset it would be charged
 * to the wrong one. A 429 with no reason is the request throttle and keeps the
 * event under its key. Standalone: no native kernel.
 */
public final class QuotaRefusalTest {

    static int fails = 0;
    static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    static final String RESETS_AT = "2026-11-01T00:00:00Z";

    /** A usage endpoint with an allowance, a period reset and key dedup. */
    static final class Engine {
        long allowance, used;
        int throttleNext;
        final Set<String> seen = new HashSet<>();
        final List<String> received = new ArrayList<>();
        HttpServer server;

        synchronized void handle(HttpExchange ex) throws java.io.IOException {
            @SuppressWarnings("unchecked")
            Map<String,Object> m = (Map<String,Object>) Json.parse(
                    new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            String key = (String) m.get("idempotency_key");
            long units = Cache.asLong(m.get("units"), 0);
            received.add(key);
            int status = 200;
            String body = "{\"status\":\"ok\"}";
            if (throttleNext > 0) {
                throttleNext--;
                status = 429;
                body = "{\"error\":\"rate_limited\",\"message\":\"slow down\",\"status\":429}";
            } else if (!seen.contains(key)) {
                if (used + units > allowance) {
                    status = 429;
                    body = "{\"error\":\"rate_limited\",\"message\":\"quota\",\"status\":429,"
                         + "\"reason\":\"quota_exhausted\",\"resets_at\":\"" + RESETS_AT + "\"}";
                } else {
                    seen.add(key);
                    used += units;
                }
            }
            byte[] b = body.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(status, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        }

        int start() throws Exception {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/api/v1/licenses/usage", this::handle);
            server.start();
            return server.getAddress().getPort();
        }
    }

    record Setup(Client client, Cache cache, Path dir) {}

    static Setup setup(int port) throws Exception {
        Path dir = Files.createTempDirectory("sawabona-java-quota");
        String slug = "demo", lk = "QUOTA-KEY";
        String host;
        try { host = InetAddress.getLocalHost().getHostName(); } catch (Exception e) { host = "unknown"; }
        String deviceHash = Crypto.sha256Hex((slug + ":" + host).getBytes(StandardCharsets.UTF_8));
        Cache cache = new Cache(dir.toString(), lk, deviceHash, 1_000_000);
        Map<String,Object> inner = new LinkedHashMap<>();
        inner.put("token", "seed.jwt.token");
        inner.put("features", new ArrayList<Object>());
        inner.put("expires_at", "");
        inner.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
        cache.save(inner);

        Client.Config cfg = new Client.Config();
        cfg.serverUrl = "http://127.0.0.1:" + port;
        cfg.allowInsecureHttp = true;
        cfg.licenseKey = lk;
        cfg.productSlug = slug;
        cfg.cacheDir = dir.toString();
        cfg.allowUnsignedFallback = true;
        return new Setup(new Client(cfg), cache, dir);
    }

    static int spoolSize(Cache cache) {
        Map<String,List<Cache.BufferedDelta>> claimed = cache.claimUsageDeltas();
        int n = 0;
        for (Map.Entry<String,List<Cache.BufferedDelta>> e : claimed.entrySet()) {
            for (Cache.BufferedDelta d : e.getValue()) {
                n++;
                cache.releaseDelta(e.getKey(), d.quantity(), d.idempotencyKey());
            }
        }
        return n;
    }

    public static void main(String[] args) throws Exception {
        quotaRefusalRetiresAndResetAcceptsNewUsage();
        throttleKeepsTheEvent();
        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }

    static void quotaRefusalRetiresAndResetAcceptsNewUsage() throws Exception {
        System.out.println("quotaRefusalRetiresAndResetAcceptsNewUsage:");
        Engine eng = new Engine();
        Setup s = setup(eng.start());
        try {
            List<String> buffered = List.of("k-1", "k-2", "k-3");
            for (String k : buffered) check(s.cache().rebufferDelta("api_call", 1, k), "buffered " + k);

            UsageQuotaExhaustedException thrown = null;
            try {
                s.client().trackUsage("api_call", 1, null);
            } catch (UsageQuotaExhaustedException e) {
                thrown = e;
            }
            check(thrown != null, "live event over the allowance throws UsageQuotaExhaustedException");
            check(thrown != null && "quota_exhausted".equals(thrown.reason())
                    && RESETS_AT.equals(thrown.resetsAt()), "exception carries reason and resets_at");
            check(spoolSize(s.cache()) == 0, "refused events left the buffer; the live one never entered it");

            List<Client.DroppedUsage> dropped = s.client().takeDroppedUsage();
            Set<String> keys = new HashSet<>();
            boolean shape = true;
            for (Client.DroppedUsage d : dropped) {
                keys.add(d.idempotencyKey());
                shape &= "api_call".equals(d.eventType()) && d.units() == 1
                        && "quota_exhausted".equals(d.reason()) && RESETS_AT.equals(d.resetsAt());
            }
            check(keys.equals(Set.copyOf(buffered)) && dropped.size() == 3, "all three reported as dropped: " + keys);
            check(shape, "each dropped event carries event type, units, reason, resets_at");
            check(s.client().takeDroppedUsage().isEmpty(), "each dropped event is handed over once");

            synchronized (eng) { eng.used = 0; eng.allowance = 10; eng.received.clear(); }
            Client.Usage u = s.client().trackUsage("api_call", 1, null);
            synchronized (eng) {
                check("ok".equals(u.status()), "after the reset a new event is accepted");
                check(eng.received.size() == 1 && !buffered.contains(eng.received.get(0)),
                        "retired events are not resent: " + eng.received);
                check(eng.used == 1, "the engine counted exactly the new event");
            }
        } finally {
            eng.server.stop(0);
            deleteRecursive(s.dir());
        }
    }

    static void throttleKeepsTheEvent() throws Exception {
        System.out.println("throttleKeepsTheEvent:");
        Engine eng = new Engine();
        eng.allowance = 10;
        eng.throttleNext = 1;
        Setup s = setup(eng.start());
        try {
            s.cache().rebufferDelta("api_call", 1, "k-throttled");
            s.client().trackUsage("live", 1, null);   // replay throttled, live accepted
            check(s.client().takeDroppedUsage().isEmpty(), "a throttle drops nothing");
            check(spoolSize(s.cache()) == 1, "the throttled event stays buffered");
            s.client().trackUsage("live", 1, null);   // replay retried
            synchronized (eng) {
                check(eng.received.get(0).equals("k-throttled") && eng.received.get(2).equals("k-throttled"),
                        "the retry resends the same key: " + eng.received);
                check(eng.seen.contains("k-throttled"), "the retried event is counted");
            }
            check(spoolSize(s.cache()) == 0, "accepted event leaves the buffer");

            synchronized (eng) { eng.throttleNext = 1; }
            boolean plain = false;
            try {
                s.client().trackUsage("live", 1, null);
            } catch (UsageQuotaExhaustedException e) {
                plain = false;
            } catch (SawabonaException e) {
                plain = true;
            }
            check(plain, "a live throttle is an ordinary SawabonaException, not a quota refusal");
        } finally {
            eng.server.stop(0);
            deleteRecursive(s.dir());
        }
    }

    static void deleteRecursive(Path p) throws Exception {
        try (Stream<Path> w = Files.walk(p)) {
            w.sorted(Comparator.reverseOrder()).forEach(x -> x.toFile().delete());
        }
    }
}
