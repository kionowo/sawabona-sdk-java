package dev.sawabona.sdk;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A licence refused at the CHALLENGE stage is a denial, not an
 * outage. The cache is seeded and the client is allowed to serve it offline,
 * so the only thing standing between a refused licence and a working product is
 * the classification: 400/401/403/404 must throw {@link LicenseInvalidException}
 * with the engine's status, message and reason, without a retry, and must
 * invalidate the cache. A 503 is the control: that one IS an outage, and the
 * seeded cache is served.
 *
 * Standalone: the refusal comes before any proof, so no native kernel is used.
 */
public final class ChallengeRefusalTest {

    static int fails = 0;
    static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    public static void main(String[] args) throws Exception {
        for (int status : new int[]{400, 401, 403, 404}) {
            deniedAtChallenge(status, false);
            deniedAtChallenge(status, true);
        }
        outageAtChallengeServesTheCache();
        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }

    static HttpServer challengeServer(int status, AtomicInteger hits) throws Exception {
        return challengeServer(status, hits, false);
    }

    /**
     * {@code legacy}: the envelope that put the sentence in {@code error}. The
     * current one carries a generic code there ({@code bad_request}) and the
     * sentence in {@code message}; either way the sentence is what is read.
     */
    static HttpServer challengeServer(int status, AtomicInteger hits, boolean legacy) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/geometric-proof/challenge", (HttpExchange ex) -> {
            ex.getRequestBody().readAllBytes();
            hits.incrementAndGet();
            String json = legacy
                    ? "{\"error\":\"License has been revoked\",\"reason\":\"license_revoked\"}"
                    : "{\"error\":\"bad_request\",\"message\":\"License has been revoked\","
                            + "\"status\":" + status + ",\"reason\":\"license_revoked\"}";
            byte[] body = json.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(status, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.start();
        return server;
    }

    static Client clientFor(HttpServer server, Path dir, String lk) {
        Client.Config cfg = new Client.Config();
        cfg.serverUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        cfg.licenseKey = lk;
        cfg.productSlug = "demo";
        cfg.cacheDir = dir.toString();
        cfg.retryAttempts = 3;
        cfg.allowUnsignedFallback = true;
        cfg.allowInsecureOfflineCache = true; // an outage WOULD serve the seeded cache
        cfg.allowInsecureHttp = true;         // a loopback test server
        return new Client(cfg);
    }

    static void deniedAtChallenge(int status, boolean legacy) throws Exception {
        System.out.println("deniedAtChallenge(" + status + (legacy ? ", legacy envelope" : "") + "):");
        AtomicInteger hits = new AtomicInteger();
        HttpServer server = challengeServer(status, hits, legacy);
        Path dir = Files.createTempDirectory("sawabona-java-challenge-" + status);
        String lk = "CHALLENGE-DENIED-" + status;
        try {
            SawabonaTest.seedUnsignedCache(dir.toString(), lk, "demo", "premium");
            Cache cache = SawabonaTest.cacheFor(dir.toString(), lk, "demo");
            check(cache.load() != null, "cache seeded");

            LicenseInvalidException refused = null;
            Client.Validation served = null;
            try {
                served = clientFor(server, dir, lk).validate();
            } catch (LicenseInvalidException e) {
                refused = e;
            }
            check(served == null, "the seeded cache is NOT served");
            check(refused != null, "a LicenseInvalidException is thrown");
            if (refused != null) {
                check(Integer.valueOf(status).equals(refused.statusCode()), "status preserved: " + refused.statusCode());
                check("License has been revoked".equals(refused.detail()), "message preserved: " + refused.detail());
                check("license_revoked".equals(refused.reason()), "reason preserved: " + refused.reason());
            }
            check(hits.get() == 1, "no retry: one challenge request, got " + hits.get());
            check(cache.load() == null, "the cache is invalidated");
        } finally {
            server.stop(0);
            SawabonaTest.deleteRecursive(dir);
        }
    }

    static void outageAtChallengeServesTheCache() throws Exception {
        System.out.println("outageAtChallengeServesTheCache (control):");
        AtomicInteger hits = new AtomicInteger();
        HttpServer server = challengeServer(503, hits);
        Path dir = Files.createTempDirectory("sawabona-java-challenge-503");
        String lk = "CHALLENGE-OUTAGE";
        try {
            SawabonaTest.seedUnsignedCache(dir.toString(), lk, "demo", "premium");
            Client.Validation v = clientFor(server, dir, lk).validate();
            check("cache_fallback".equals(v.source()), "a 503 falls back to the cache: " + v.source());
            check(hits.get() == 3, "a 503 is retried: 3 challenge requests, got " + hits.get());
        } finally {
            server.stop(0);
            SawabonaTest.deleteRecursive(dir);
        }
    }
}
