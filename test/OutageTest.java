package dev.sawabona.sdk;

import com.sun.net.httpserver.HttpServer;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * An outage with nothing to fall back on ends the licence in memory too.
 *
 * A validation that failed because the server was unreachable AND no cache
 * could be served threw — and left {@code hasFeature} answering with what the
 * previous success had granted. Three ways to have nothing to serve: the entry
 * is gone, it cannot be read, or it is older than {@code offlineGraceHours}.
 * None is a refusal, so usage buffered on disk survives for the next replay;
 * and until a validation succeeds again, usage is kept locally, not sent.
 *
 * Needs the native kernel: each scenario starts from a real online validation.
 */
public final class OutageTest {

    static int fails = 0;
    static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    static final String KEY = RevocationTest.KEY;
    static final String SLUG = RevocationTest.SLUG;
    enum State { ONLINE, UNAVAILABLE, DENIED }

    record Sent(long units, String bearer) {}

    public static void main(String[] args) throws Exception {
        for (String state : List.of("missing", "unreadable", "over_age")) {
            anOutageWithNoUsableCacheDropsTheFeatures(state);
        }
        aCacheFallbackEndsTheWait();
        aRefusalEndsTheWait();
        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }

    static HttpServer server(AtomicReference<State> state, Map<String,Object> validEnvelope,
                             List<Sent> sent) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext("/", ex -> {
            String path = ex.getRequestURI().getPath();
            switch (state.get()) {
                case UNAVAILABLE -> RevocationTest.reply(ex, 503, "{}");
                case DENIED -> RevocationTest.reply(ex, 403, "{\"status\":403,\"message\":\"Licence revoked\","
                        + "\"reason\":\"license_revoked\"}");
                case ONLINE -> {
                    if (path.endsWith("/licenses/usage")) {
                        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                        @SuppressWarnings("unchecked")
                        Map<String,Object> j = (Map<String,Object>) Json.parse(body);
                        sent.add(new Sent(Cache.asLong(j.get("units"), -1),
                                ex.getRequestHeaders().getFirst("Authorization")));
                        RevocationTest.reply(ex, 200, "{\"status\":\"ok\"}");
                    } else if (path.endsWith("/geometric-proof/challenge")) {
                        RevocationTest.reply(ex, 200, "{\"challenge_id\":\"" + RevocationTest.CHALLENGE
                                + "\",\"seed\":42,\"ops\":[],\"proof_version\":1}");
                    } else {
                        Map<String,Object> body = new LinkedHashMap<>();
                        body.put("valid", true);
                        body.put("token", RevocationTest.TOKEN);
                        body.put("signed_entitlement", validEnvelope);
                        RevocationTest.reply(ex, 200, Json.write(body));
                    }
                }
            }
        });
        s.start();
        return s;
    }

    static Client clientFor(HttpServer s, Path dir, SignedEnvelopes signer) {
        Client.Config cfg = new Client.Config();
        cfg.serverUrl = "http://127.0.0.1:" + s.getAddress().getPort();
        cfg.licenseKey = KEY;
        cfg.productSlug = SLUG;
        cfg.cacheDir = dir.toString();
        cfg.retryAttempts = 1;
        cfg.offlineGraceHours = 1;
        cfg.allowInsecureHttp = true; // a loopback test server
        cfg.trustedKeys = signer.pins();
        return new Client(cfg);
    }

    static long spooled(Path dir) throws Exception {
        Map<String,Object> all = SawabonaTest.cacheFor(dir.toString(), KEY, SLUG).allBufferedDeltas();
        return Cache.bufferedUnits(all, "api_call");
    }

    static void anOutageWithNoUsableCacheDropsTheFeatures(String cacheState) throws Exception {
        System.out.println("anOutageWithNoUsableCacheDropsTheFeatures[" + cacheState + "]:");
        SignedEnvelopes signer = new SignedEnvelopes("ed25519-outage-1");
        long now = System.currentTimeMillis() / 1000L;
        Map<String,Object> valid = RevocationTest.envelope(signer, now - 60, now + 3600);
        AtomicReference<State> state = new AtomicReference<>(State.ONLINE);
        List<Sent> sent = Collections.synchronizedList(new ArrayList<>());
        HttpServer s = server(state, valid, sent);
        Path dir = Files.createTempDirectory("sawabona-java-outage");
        try {
            Client c = clientFor(s, dir, signer);
            check("online".equals(c.validate().source()), "online validation");
            check(c.hasFeature("pro"), "online validation granted pro");
            // Usage buffered before the outage must survive it.
            SawabonaTest.cacheFor(dir.toString(), KEY, SLUG).bumpDelta("api_call", 3);

            Path entry = RevocationTest.entryFile(dir, ".json");
            if (cacheState.equals("over_age")) {
                RevocationTest.cacheEnvelope(dir, valid);
                Cache raw = SawabonaTest.cacheFor(dir.toString(), KEY, SLUG);
                Map<String,Object> inner = raw.load();
                inner.put("cached_at", (double) (now - 2 * 3600)); // older than the grace
                raw.save(inner);
            } else {
                Files.delete(entry);
                // A directory where the entry belongs: reading it fails for root
                // as for anyone, which a chmod would not guarantee.
                if (cacheState.equals("unreadable")) Files.createDirectory(entry);
            }

            state.set(State.UNAVAILABLE);
            String r = RevocationTest.validateFails(c);
            check(r == null, "nothing to serve: validation fails" + (r == null ? "" : ": " + r));
            check(!c.hasFeature("pro"), "the features a previous success granted are dropped");

            // The server is back, but this client has not validated again.
            state.set(State.ONLINE);
            Client.Usage u = c.trackUsage("api_call", 2, Map.of());
            check("offline".equals(u.status()), "usage while awaiting revalidation is kept locally");
            check(sent.isEmpty(), "no usage request went out before revalidation (" + sent + ")");
            check(spooled(dir) == 5, "buffered usage survived the outage (" + spooled(dir) + ")");

            if (cacheState.equals("unreadable")) Files.delete(entry);
            check("online".equals(c.validate().source()), "recovery: online validation");
            check(c.hasFeature("pro"), "recovery restores pro");
            check("ok".equals(c.trackUsage("api_call", 1, Map.of()).status()), "usage is sent again");
            List<Long> units = new ArrayList<>();
            boolean allBearer = true;
            for (Sent x : sent) {
                units.add(x.units());
                allBearer &= x.bearer() != null && x.bearer().startsWith("Bearer ");
            }
            Collections.sort(units);
            check(units.equals(List.of(1L, 2L, 3L)), "the kept events are replayed (" + units + ")");
            check(allBearer, "every usage request carried a token");
            check(spooled(dir) == 0, "nothing left buffered");
        } finally {
            s.stop(0);
            SawabonaTest.deleteRecursive(dir);
        }
    }

    static void aCacheFallbackEndsTheWait() throws Exception {
        System.out.println("aCacheFallbackEndsTheWait:");
        SignedEnvelopes signer = new SignedEnvelopes("ed25519-outage-2");
        long now = System.currentTimeMillis() / 1000L;
        AtomicReference<State> state = new AtomicReference<>(State.ONLINE);
        List<Sent> sent = Collections.synchronizedList(new ArrayList<>());
        HttpServer s = server(state, RevocationTest.envelope(signer, now - 60, now + 3600), sent);
        Path dir = Files.createTempDirectory("sawabona-java-outage-fallback");
        try {
            Client c = clientFor(s, dir, signer);
            c.validate();
            Path entry = RevocationTest.entryFile(dir, ".json");
            Path aside = dir.resolve(entry.getFileName() + ".aside");
            Files.move(entry, aside);
            state.set(State.UNAVAILABLE);
            check(RevocationTest.validateFails(c) == null, "nothing to serve: validation fails");
            check(!c.hasFeature("pro"), "features dropped");

            Files.move(aside, entry);
            check("cache_fallback".equals(c.validate().source()), "the cache is back: fallback serves it");
            check(c.hasFeature("pro"), "and grants pro");
            state.set(State.ONLINE);
            check("ok".equals(c.trackUsage("api_call", 2, Map.of()).status()),
                    "usage goes to the server again after the fallback");
            check(sent.size() == 1, "one usage request sent (" + sent + ")");
        } finally {
            s.stop(0);
            SawabonaTest.deleteRecursive(dir);
        }
    }

    static void aRefusalEndsTheWait() throws Exception {
        System.out.println("aRefusalEndsTheWait:");
        SignedEnvelopes signer = new SignedEnvelopes("ed25519-outage-3");
        long now = System.currentTimeMillis() / 1000L;
        AtomicReference<State> state = new AtomicReference<>(State.ONLINE);
        List<Sent> sent = Collections.synchronizedList(new ArrayList<>());
        HttpServer s = server(state, RevocationTest.envelope(signer, now - 60, now + 3600), sent);
        Path dir = Files.createTempDirectory("sawabona-java-outage-refusal");
        try {
            Client c = clientFor(s, dir, signer);
            c.validate();
            Files.delete(RevocationTest.entryFile(dir, ".json"));
            state.set(State.UNAVAILABLE);
            RevocationTest.validateFails(c);
            state.set(State.DENIED);
            boolean denied = false;
            try { c.validate(); } catch (LicenseInvalidException e) { denied = true; }
            check(denied, "the denial is thrown");
            check(!c.hasFeature("pro"), "a denied licence grants nothing");
            // No longer waiting: the event is sent (and refused), not kept.
            boolean refused = false;
            try { c.trackUsage("api_call", 1, Map.of()); } catch (SawabonaException e) { refused = true; }
            check(refused, "after a refusal usage is not silently buffered");
        } finally {
            s.stop(0);
            SawabonaTest.deleteRecursive(dir);
        }
    }
}
