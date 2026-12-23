package dev.sawabona.sdk;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * A refusal drops the licence from memory, whatever the disk does.
 *
 * <ul>
 *   <li>A cached entitlement refused during the offline fallback was removed,
 *       but nothing remembered the refusal: a valid entry that appeared
 *       afterwards (another process, a restored backup) was served again, and
 *       {@code checkQuota} kept reading the cache throughout.</li>
 *   <li>Removal failures were swallowed: {@code invalidateCache()} reported a
 *       clean drop while the refused licence stayed on disk, and a denial
 *       carried no word of it.</li>
 * </ul>
 *
 * Needs the native kernel: the scenario starts from a real online validation.
 */
public final class RevocationTest {

    static int fails = 0;
    static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    static final String KEY = "saw_revocation_key";
    static final String SLUG = "test-product";
    static final String LICENSE_ID = "33333333-3333-3333-3333-333333333333";
    static final String CHALLENGE = "55555555-5555-5555-5555-555555555555";
    static final String TOKEN = "a.eyJmZWF0dXJlcyI6W119.c";

    enum State { ONLINE, UNAVAILABLE, DENIED }

    public static void main(String[] args) throws Exception {
        aRefusedFallbackDropsTheFeaturesAndStaysRefused();
        aCacheThatCannotBeRemovedStillLosesTheLicence();
        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }

    /** A signed entitlement granting "pro", valid over [nbf, exp], unlimited api calls. */
    static Map<String,Object> envelope(SignedEnvelopes signer, long nbf, long exp) {
        Map<String,Object> p = signer.claims(LICENSE_ID, SLUG, SignedEnvelopes.deviceHashFor(SLUG),
                CHALLENGE, SignedEnvelopes.limit("api_calls_month", null), KEY);
        p.put("features", new ArrayList<Object>(List.of("pro")));
        @SuppressWarnings("unchecked")
        Map<String,Object> ent = (Map<String,Object>) p.get("entitlements");
        ent.put("features", new ArrayList<Object>(List.of("pro")));
        p.put("iat", nbf);
        p.put("nbf", nbf);
        p.put("exp", exp);
        return signer.envelope(p);
    }

    static void reply(HttpExchange ex, int status, String body) throws java.io.IOException {
        ex.getRequestBody().readAllBytes();
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(status, b.length);
        ex.getResponseBody().write(b);
        ex.close();
    }

    static HttpServer server(AtomicReference<State> state, Map<String,Object> validEnvelope) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext("/", ex -> {
            switch (state.get()) {
                case UNAVAILABLE -> reply(ex, 503, "{}");
                case DENIED -> reply(ex, 403, "{\"status\":403,\"message\":\"Licence revoked\","
                        + "\"reason\":\"license_revoked\"}");
                case ONLINE -> {
                    if (ex.getRequestURI().getPath().endsWith("/geometric-proof/challenge")) {
                        reply(ex, 200, "{\"challenge_id\":\"" + CHALLENGE + "\",\"seed\":42,"
                                + "\"ops\":[],\"proof_version\":1}");
                    } else {
                        Map<String,Object> body = new LinkedHashMap<>();
                        body.put("valid", true);
                        body.put("token", TOKEN);
                        body.put("signed_entitlement", validEnvelope);
                        reply(ex, 200, Json.write(body));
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
        cfg.allowInsecureHttp = true; // a loopback test server
        cfg.trustedKeys = signer.pins();
        return new Client(cfg);
    }

    /** Write a cache entry around {@code envelope}, as a validation would have. */
    static void cacheEnvelope(Path dir, Map<String,Object> envelope) throws Exception {
        Map<String,Object> inner = new LinkedHashMap<>();
        inner.put("token", TOKEN);
        inner.put("features", new ArrayList<Object>(List.of("pro")));
        inner.put("expires_at", "");
        inner.put("usage_deltas", new LinkedHashMap<String,Object>());
        inner.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
        inner.put("signed_entitlement", envelope);
        inner.put("license_id", LICENSE_ID);
        SawabonaTest.cacheFor(dir.toString(), KEY, SLUG).save(inner);
    }

    static Path entryFile(Path dir, String suffix) {
        String keyHash = Crypto.sha256Hex(KEY.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
        return dir.resolve("license_" + keyHash + suffix);
    }

    static String validateFails(Client c) {
        try {
            Client.Validation v = c.validate();
            return "served from " + v.source();
        } catch (SawabonaException e) {
            return null;
        }
    }

    static void aRefusedFallbackDropsTheFeaturesAndStaysRefused() throws Exception {
        System.out.println("aRefusedFallbackDropsTheFeaturesAndStaysRefused:");
        SignedEnvelopes signer = new SignedEnvelopes("ed25519-revocation-1");
        long now = System.currentTimeMillis() / 1000L;
        Map<String,Object> valid = envelope(signer, now - 60, now + 3600);
        AtomicReference<State> state = new AtomicReference<>(State.ONLINE);
        HttpServer s = server(state, valid);
        Path dir = Files.createTempDirectory("sawabona-java-revocation");
        try {
            Client c = clientFor(s, dir, signer);
            check("online".equals(c.validate().source()), "online validation");
            check(c.hasFeature("pro"), "online validation granted pro");

            // Offline, and the cached entitlement has expired since.
            cacheEnvelope(dir, envelope(signer, now - 7200, now - 3600));
            state.set(State.UNAVAILABLE);
            String r = validateFails(c);
            check(r == null, "an expired cached entitlement is refused" + (r == null ? "" : ": " + r));
            check(!c.hasFeature("pro"), "a refused cache drops its features");
            check(!Files.exists(entryFile(dir, ".json")), "the refused entry is removed");

            // A valid entry appearing afterwards does not bring the licence back
            // to THIS client while it is offline.
            cacheEnvelope(dir, valid);
            r = validateFails(c);
            check(r == null, "a refused cache is not served again offline" + (r == null ? "" : ": " + r));
            check(!c.hasFeature("pro"), "a refused cache grants nothing");
            check(!c.checkQuota("api_call", 1), "checkQuota does not read a refused cache");

            // Only the server lifts the refusal; after that the cache serves again.
            state.set(State.ONLINE);
            check("online".equals(c.validate().source()), "online validation lifts the refusal");
            state.set(State.UNAVAILABLE);
            check("cache_fallback".equals(c.validate().source()), "after that the cache serves again");
            check(c.hasFeature("pro") && c.checkQuota("api_call", 1), "and grants again");
        } finally {
            s.stop(0);
            SawabonaTest.deleteRecursive(dir);
        }
    }

    static void aCacheThatCannotBeRemovedStillLosesTheLicence() throws Exception {
        System.out.println("aCacheThatCannotBeRemovedStillLosesTheLicence:");
        SignedEnvelopes signer = new SignedEnvelopes("ed25519-revocation-2");
        long now = System.currentTimeMillis() / 1000L;
        AtomicReference<State> state = new AtomicReference<>(State.ONLINE);
        HttpServer s = server(state, envelope(signer, now - 60, now + 3600));
        Path dir = Files.createTempDirectory("sawabona-java-revocation-cleanup");
        try {
            Client c = clientFor(s, dir, signer);
            c.validate();
            check(c.hasFeature("pro"), "online validation granted pro");

            // A non-empty directory where the usage spool belongs: deleteIfExists
            // refuses it, which is a real removal failure, not a simulated one.
            Path blocker = entryFile(dir, ".usage.json");
            Files.createDirectory(blocker);
            Files.writeString(blocker.resolve("keep"), "x");

            SawabonaException thrown = null;
            try {
                c.invalidateCache();
            } catch (SawabonaException e) {
                thrown = e;
            }
            check(thrown != null && thrown.getCause() instanceof java.nio.file.DirectoryNotEmptyException,
                    "invalidateCache reports the file it could not remove: " + thrown);
            check(!c.hasFeature("pro"), "the licence is dropped anyway");
            check(!c.checkQuota("api_call", 1), "checkQuota does not read a refused cache");

            c.validate();
            check(c.hasFeature("pro"), "an online validation brings it back");

            // A denial with the same failing cleanup throws the DENIAL, carrying
            // the cleanup failure beside it.
            state.set(State.DENIED);
            LicenseInvalidException denied = null;
            Exception other = null;
            try {
                c.validate();
            } catch (LicenseInvalidException e) {
                denied = e;
            } catch (Exception e) {
                other = e;
            }
            check(denied != null, "the refusal is not replaced" + (other == null ? "" : ": " + other));
            check(denied != null && "license_revoked".equals(denied.reason()), "reason preserved");
            check(denied != null && denied.cacheCleanupError() instanceof java.nio.file.DirectoryNotEmptyException,
                    "the cleanup failure travels with the refusal");
            check(!c.hasFeature("pro") && !c.checkQuota("api_call", 1), "a denied licence grants nothing");
        } finally {
            s.stop(0);
            SawabonaTest.deleteRecursive(dir);
        }
    }
}
