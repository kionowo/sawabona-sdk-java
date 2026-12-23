package dev.sawabona.sdk;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Verifiable offline tests: KAT proof parity through the FFM binding + the
 *  client's offline-safe paths. The networked flow is integration-tested. */
public class SawabonaTest {
    static final String EXPECTED_KAT_GPV_HEX =
            "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e";

    static int fails = 0;
    static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    public static void main(String[] args) throws Exception {
        // Child-process branch: construct a client with the insecure offline-cache
        // dev flag under SAWABONA_ENVIRONMENT=production (set by the parent) and
        // assert construction is REFUSED, for that flag. Exit 0 iff it threw
        // naming it. Spawned by commentTwoTests (env vars can't be set
        // in-process on the JVM). A pinned key and https, so that no other
        // development opt-in is what gets refused.
        if (args.length > 0 && "__c2_prod_child__".equals(args[0])) {
            Client.Config pc = new Client.Config();
            pc.serverUrl = "https://license.example.com";
            pc.licenseKey = "PROD-KEY";
            pc.productSlug = "demo";
            pc.cacheDir = System.getProperty("java.io.tmpdir") + "/sawabona-c2-prod-child";
            pc.trustedKeys = Map.of(KID, PUBKEY);
            pc.allowInsecureOfflineCache = true;   // must be refused in production
            try { new Client(pc); } catch (SawabonaException e) {
                System.exit(e.getMessage().contains("allowInsecureOfflineCache") ? 0 : 3);
            }
            System.exit(2); // constructed without throwing → bug
        }

        // KAT
        Proof.Result r = Proof.compute("SAW-KAT-FIXED-KEY", "kat-device-hash", "chal_kat0000000001",
                7654321L, "[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]",
                Proof.Versions.CURRENT, true);
        String hex = Crypto.hex(Base64.getDecoder().decode(r.gpv()));
        check(hex.equals(EXPECTED_KAT_GPV_HEX), "KAT GPV proof matches golden vector");

        // requireGpv=false → no gpv
        Proof.Result r2 = Proof.compute("SAW-KAT-FIXED-KEY", "kat-device-hash", "chal_kat0000000001",
                7654321L, "[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]",
                Proof.Versions.CURRENT, false);
        check(r2.proof() != null && r2.gpv() == null, "no GPV when requireGpv=false");

        // JSON round-trip (the hand-rolled parser)
        Object parsed = Json.parse("{\"a\":[1,2,3],\"b\":\"x\",\"c\":true,\"n\":null}");
        check(Json.write(parsed).equals("{\"a\":[1,2,3],\"b\":\"x\",\"c\":true,\"n\":null}"), "JSON round-trip");

        // bad config throws
        boolean threw = false;
        try { new Client(new Client.Config()); } catch (SawabonaException e) { threw = true; }
        check(threw, "bad config throws SawabonaException");

        // offline client: no cache → quota denies, no features.
        // No pin here, so it must explicitly opt into unsigned/TLS-trust.
        Client.Config cfg = new Client.Config();
        cfg.serverUrl = "http://localhost:9/";
        cfg.allowInsecureHttp = true;
        cfg.licenseKey = "TEST-LICENSE-KEY";
        cfg.productSlug = "demo";
        cfg.cacheDir = System.getProperty("java.io.tmpdir") + "/sawabona-java-test-cache";
        cfg.allowUnsignedFallback = true;
        Client c = new Client(cfg);
        check(!c.checkQuota("api_call", 1), "no cache → quota denied");
        check(!c.hasFeature("anything"), "no validation → no features");

        // --- Require-signed posture --------------------------------
        commentTwoTests();

        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }

    // A real Ed25519 public key (the cross-impl KAT anchor) — a valid trust
    // anchor to pin; it will never verify the forged, UNSIGNED entry below.
    static final String KID = "ed25519-catalog-1";
    static final String PUBKEY = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";

    /** Require a pinned key; refuse an unsigned offline cache. */
    static void commentTwoTests() throws Exception {
        // A. Strict by default: a client with no trust anchor (a non-hosted
        //    URL, nothing pinned, no development opt-in) is refused.
        Client.Config c1 = new Client.Config();
        c1.serverUrl = "http://localhost:9/";
        c1.allowInsecureHttp = true;
        c1.licenseKey = "REQUIRE-SIGNED-KEY";
        c1.productSlug = "demo";
        c1.cacheDir = System.getProperty("java.io.tmpdir") + "/sawabona-java-c2-a";
        boolean threw = false;
        try { new Client(c1); } catch (SawabonaException e) { threw = true; }
        check(threw, "require-signed: construction without a trust anchor fails");

        // B. A forged UNSIGNED cache entry is rejected + invalidated when a key
        //    is pinned (the offline gate), even though its HMAC seal is valid.
        String slug = "demo", lk = "FORGE-KEY";
        Path dir = Files.createTempDirectory("sawabona-java-c2-b");
        String host;
        try { host = InetAddress.getLocalHost().getHostName(); } catch (Exception e) { host = "unknown"; }
        String deviceHash = Crypto.sha256Hex((slug + ":" + host).getBytes(StandardCharsets.UTF_8));

        Cache forged = new Cache(dir.toString(), lk, deviceHash, 1_000_000);
        Map<String,Object> inner = new LinkedHashMap<>();
        inner.put("token", "forged.jwt.token");
        inner.put("features", new ArrayList<Object>(List.of("premium")));
        inner.put("expires_at", "");
        inner.put("usage_deltas", new LinkedHashMap<String,Object>());
        inner.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
        // NOTE: deliberately NO signed_entitlement — a locally-forgeable entry.
        forged.save(inner);
        check(forged.load() != null, "forged entry is HMAC-sealed and loadable (seal is forgeable)");

        Client.Config c2 = new Client.Config();
        c2.serverUrl = "http://localhost:9/";
        c2.allowInsecureHttp = true; // unreachable → offline fallback
        c2.licenseKey = lk;
        c2.productSlug = slug;
        c2.cacheDir = dir.toString();
        c2.retryAttempts = 1;
        c2.trustedKeys = Map.of(KID, PUBKEY); // key PINNED
        Client cc = new Client(c2);
        boolean rejected = false;
        try { cc.validate(); } catch (SawabonaException e) { rejected = true; }
        check(rejected, "pinned key + forged UNSIGNED cache → offline fallback refused");
        check(forged.load() == null, "refused forged cache entry was invalidated");

        deleteRecursive(dir);

        // C. Online rollout flag vs the distinct offline dev flag ---------------
        //    (1) allowUnsignedFallback alone (the ONLINE flag) does NOT serve an
        //        unsigned OFFLINE cache — it is rejected.
        //    (2) the DISTINCT allowInsecureOfflineCache dev flag serves it (non-prod).
        //    (3) allowInsecureOfflineCache is refused in production.
        offlineRolloutVsDevFlagTests();
    }

    /** Online rollout flag never authorizes the offline cache;
     *  only the distinct dev flag does (and never in production). */
    static void offlineRolloutVsDevFlagTests() throws Exception {
        // (1) allowUnsignedFallback (ONLINE only) must NOT serve an unsigned cache.
        Path d1 = Files.createTempDirectory("sawabona-java-c2-c1");
        String slug = "demo", lk = "ONLINE-FLAG-KEY";
        seedUnsignedCache(d1.toString(), lk, slug, "premium");
        Cache probe1 = cacheFor(d1.toString(), lk, slug);
        check(probe1.load() != null, "unsigned cache seeded (online-flag case)");

        Client.Config cf1 = new Client.Config();
        cf1.serverUrl = "http://localhost:9/";
        cf1.allowInsecureHttp = true; // unreachable → offline fallback
        cf1.licenseKey = lk;
        cf1.productSlug = slug;
        cf1.cacheDir = d1.toString();
        cf1.retryAttempts = 1;
        cf1.allowUnsignedFallback = true; // ONLINE rollout flag ONLY (no pin, no dev flag)
        Client on = new Client(cf1);
        boolean rejected = false;
        try { on.validate(); } catch (SawabonaException e) { rejected = true; }
        check(rejected, "allowUnsignedFallback does NOT serve the offline cache — rejected");
        check(probe1.load() == null, "rejected unsigned cache was invalidated");
        deleteRecursive(d1);

        // (2) allowInsecureOfflineCache (DEV flag) serves the unsigned cache (non-prod).
        //     allowUnsignedFallback is also set only to satisfy the require-signed
        //     construction guard (no pin) — it is NOT what authorizes the serve.
        Path d2 = Files.createTempDirectory("sawabona-java-c2-c2");
        String lk2 = "DEV-FLAG-KEY";
        seedUnsignedCache(d2.toString(), lk2, slug, "premium");

        Client.Config cf2 = new Client.Config();
        cf2.serverUrl = "http://localhost:9/";
        cf2.allowInsecureHttp = true;
        cf2.licenseKey = lk2;
        cf2.productSlug = slug;
        cf2.cacheDir = d2.toString();
        cf2.retryAttempts = 1;
        cf2.allowUnsignedFallback = true;      // construction guard only
        cf2.allowInsecureOfflineCache = true;  // THIS authorizes serving the unsigned cache
        Client dev = new Client(cf2);
        Client.Validation dv = null;
        boolean threw = false;
        try { dv = dev.validate(); } catch (SawabonaException e) { threw = true; }
        check(!threw && dv != null && "cache_fallback".equals(dv.source())
                && dv.hasFeature("premium"),
                "allowInsecureOfflineCache serves the unsigned offline cache (non-prod)");
        deleteRecursive(d2);

        // (3) allowInsecureOfflineCache is refused in production (child JVM with
        //     SAWABONA_ENVIRONMENT=production; env can't be set in-process).
        String javaBin = System.getProperty("java.home") + "/bin/java";
        String cp = System.getProperty("java.class.path");
        List<String> cmd = new ArrayList<>();
        cmd.add(javaBin);
        cmd.add("--enable-preview");
        cmd.add("--enable-native-access=ALL-UNNAMED");
        String ffi = System.getProperty("sawabona.ffi.lib");
        if (ffi != null) cmd.add("-Dsawabona.ffi.lib=" + ffi);
        cmd.add("-cp"); cmd.add(cp);
        cmd.add("dev.sawabona.sdk.SawabonaTest");
        cmd.add("__c2_prod_child__");
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.environment().put("SAWABONA_ENVIRONMENT", "production");
        pb.redirectErrorStream(true);
        pb.redirectOutput(ProcessBuilder.Redirect.INHERIT);
        int code = pb.start().waitFor();
        check(code == 0, "allowInsecureOfflineCache refused in production (child exit " + code + ")");
    }

    /** Cache for the deviceHash the Client derives from (slug + ":" + hostname). */
    static Cache cacheFor(String dir, String licenseKey, String slug) throws Exception {
        String host;
        try { host = InetAddress.getLocalHost().getHostName(); } catch (Exception e) { host = "unknown"; }
        String deviceHash = Crypto.sha256Hex((slug + ":" + host).getBytes(StandardCharsets.UTF_8));
        return new Cache(dir, licenseKey, deviceHash, 1_000_000);
    }

    /** Seed a valid-HMAC but UNSIGNED (no signed_entitlement) cache entry. */
    /** A JWT whose payload decodes and whose `exp` is far in the future.
     *  "unsigned.jwt.token" is three dot-separated words, not a JWT: its middle
     *  segment is not JSON, so the unsigned cache path now refuses it before it
     *  can be served — which is correct, and made the 503 control unable to
     *  test what it is for. */
    static String unexpiredJwt() {
        java.util.Base64.Encoder b64 = java.util.Base64.getUrlEncoder().withoutPadding();
        String header = b64.encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"
                .getBytes(StandardCharsets.UTF_8));
        String payload = b64.encodeToString(("{\"exp\":" + (System.currentTimeMillis() / 1000L + 86400) + "}")
                .getBytes(StandardCharsets.UTF_8));
        return header + "." + payload + ".not-verified-client-side";
    }

    static void seedUnsignedCache(String dir, String licenseKey, String slug, String feature) throws Exception {
        Cache cache = cacheFor(dir, licenseKey, slug);
        Map<String,Object> inner = new LinkedHashMap<>();
        inner.put("token", unexpiredJwt());
        inner.put("features", new ArrayList<Object>(List.of(feature)));
        inner.put("expires_at", "");
        inner.put("usage_deltas", new LinkedHashMap<String,Object>());
        inner.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
        cache.save(inner);
    }

    static void deleteRecursive(Path dir) {
        try {
            if (!Files.exists(dir)) return;
            Files.walk(dir)
                    .sorted((a, b) -> b.getNameCount() - a.getNameCount())
                    .forEach(p -> { try { Files.deleteIfExists(p); } catch (Exception ignore) { } });
        } catch (Exception ignore) { }
    }
}
