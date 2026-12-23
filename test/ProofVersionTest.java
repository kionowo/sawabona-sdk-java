package dev.sawabona.sdk;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * A protocol upgrade is not a revoked licence.
 *
 * <p>The challenge says which version of the proof exchange is running. The
 * value was read by nobody here: the kernel was always asked for version 1. The
 * day the engine advertises 2, this client would answer in 1, be refused with
 * HTTP 400/403, and report that as {@link LicenseInvalidException} — the one
 * error class that is authoritative, never retried, and invalidates the cache.
 * A customer whose SDK was simply old would be told their licence was invalid
 * and lose their offline grace with it.
 *
 * <p>So the version is read BEFORE any proof is computed, and a version this
 * build cannot answer raises a plain {@link SawabonaException}: upgrade
 * required, nothing said about the licence, cache untouched.
 *
 * <p>Standalone: every case here stops before the kernel is called.
 */
public final class ProofVersionTest {

    private static final String SLUG = "demo";
    private static final String KEY = "PROOF-VERSION-TEST-KEY";

    private static int fails = 0;

    private static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    /** An engine whose challenge carries `versionJson` verbatim (or nothing). */
    private static HttpServer challengeServer(String versionJson) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v1/geometric-proof/challenge", (HttpExchange ex) -> {
            ex.getRequestBody().readAllBytes();
            String version = versionJson == null ? "" : "\"proof_version\":" + versionJson + ",";
            byte[] body = ("{\"challenge_id\":\"ch-001\",\"seed\":42," + version
                    + "\"ops\":[{\"op_type\":\"translate\",\"params\":{\"x\":10}}],"
                    + "\"expires_at\":\"2099-01-01T00:00:00Z\"}").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.start();
        return server;
    }

    /** What validate() threw, as a (class, message) pair. */
    private record Thrown(boolean authoritative, String message) {}

    private static Thrown validateAgainst(String versionJson) throws Exception {
        HttpServer server = challengeServer(versionJson);
        Path dir = Files.createTempDirectory("sawabona-java-proof-version");
        try {
            Client.Config cfg = new Client.Config();
            cfg.serverUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            cfg.allowInsecureHttp = true;
            cfg.licenseKey = KEY;
            cfg.productSlug = SLUG;
            cfg.cacheDir = dir.toString();
            cfg.retryAttempts = 1;
            cfg.allowUnsignedFallback = true;
            try {
                new Client(cfg).validate();
                return new Thrown(false, null);
            } catch (LicenseInvalidException e) {
                return new Thrown(true, e.getMessage());
            } catch (SawabonaException e) {
                return new Thrown(false, e.getMessage());
            } catch (Throwable t) {
                // A supported version gets past this check and reaches the
                // kernel, which this standalone run does not load. That is the
                // pass condition for those cases, not a failure.
                return new Thrown(false, "reached the kernel");
            }
        } finally {
            server.stop(0);
        }
    }

    public static void main(String[] args) throws Exception {
        System.out.println("the advertised proof_version is read, and an upgrade is not a denial:");

        // A version this build cannot answer: refused here, locally, and NOT as
        // a licence denial.
        Thrown future = validateAgainst("2");
        check(!future.authoritative(), "an unsupported future version is not an authoritative denial");
        check(future.message() != null && future.message().contains("proof_version 2"),
                "the refusal names the version the engine asked for");
        check(future.message() != null && future.message().contains("upgrade"),
                "the refusal says what the customer should do");

        // Malformed: a string, and a fraction. Neither is a version.
        for (String bad : new String[]{"\"two\"", "1.5"}) {
            Thrown t = validateAgainst(bad);
            check(!t.authoritative(), "a malformed proof_version (" + bad + ") is not a denial");
            check(t.message() != null && t.message().contains("malformed proof_version"),
                    "the refusal says the value was malformed (" + bad + ")");
        }

        // Missing and 1 both mean version 1, so both get past the version check
        // and fail later — at the kernel or the network, never here.
        for (String supported : new String[]{null, "1"}) {
            Thrown t = validateAgainst(supported);
            String label = supported == null ? "a missing" : "an advertised";
            check(t.message() == null || !t.message().contains("proof_version"),
                    label + " version 1 passes the version check");
        }

        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }
}
