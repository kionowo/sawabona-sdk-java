package dev.sawabona.sdk;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * The trust a licence client starts with.
 *
 * <ul>
 *   <li>The hosted engine's key is compiled in, and used for a server URL whose
 *       host is {@code api.sawabona.dev} only (any case, any port), added to
 *       whatever the caller pinned.</li>
 *   <li>Signed entitlements are required everywhere, not only in production:
 *       a client with no trust anchor is refused, and the refusal names both
 *       ways out.</li>
 *   <li>Every development opt-in is refused at construction in production,
 *       whatever the URL.</li>
 *   <li>{@code SAWABONA_ENVIRONMENT} is the only variable read:
 *       {@code ENVIRONMENT} and {@code NODE_ENV} mean nothing.</li>
 * </ul>
 *
 * <p>The environment cannot be changed inside a running JVM, so the production
 * cases run this class again in a child JVM with the variables set. Standalone:
 * nothing here reaches an engine or the native kernel.
 */
public final class TrustAnchorTest {

    static int fails = 0;
    static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    static final String HOSTED = "https://api.sawabona.dev";
    static final String SELF_HOSTED = "https://license.example.com";
    static final String HOSTED_KID = "ed25519-catalog-1";
    static final String KEY = "saw_trust_anchor_test_key";
    static final String SLUG = "demo";
    static final String PROBE = "--probe-environment";

    static Path dir;

    static Client.Config cfg(String url) {
        Client.Config c = new Client.Config();
        c.serverUrl = url;
        c.licenseKey = KEY;
        c.productSlug = SLUG;
        c.cacheDir = dir.toString();
        return c;
    }

    /** The refusal message, or null when construction succeeded. */
    static String refusalFor(Client.Config c) {
        try {
            new Client(c);
            return null;
        } catch (SawabonaException e) {
            return e.getMessage();
        }
    }

    public static void main(String[] args) throws Exception {
        dir = Files.createTempDirectory("sawabona-java-trust");
        if (args.length > 0 && PROBE.equals(args[0])) {
            probeEnvironment();
            return;
        }
        constants();
        hostedAnchor();
        merging();
        hostedRefusesUnsigned();
        productionValues();
        environment();
        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }

    static void constants() {
        System.out.println("the embedded trust anchor is the canonical one:");
        // sawabona/docs/hosted-trust-anchors.json
        check(Client.HOSTED_ENGINE_HOSTS.equals(Set.of("api.sawabona.dev")), "HOSTED_ENGINE_HOSTS");
        check(Client.HOSTED_TRUST_ANCHORS.equals(
                Map.of(HOSTED_KID, "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo=")), "HOSTED_TRUST_ANCHORS");
        boolean frozen = false;
        try { Client.HOSTED_TRUST_ANCHORS.put("x", "y"); } catch (UnsupportedOperationException e) { frozen = true; }
        check(frozen, "HOSTED_TRUST_ANCHORS cannot be changed at run time");
    }

    static void hostedAnchor() throws Exception {
        System.out.println("the hosted engine needs no pin; no other host gets its key:");
        for (String url : new String[]{HOSTED, "https://API.Sawabona.DEV/", HOSTED + ":443", HOSTED + ":443/"}) {
            try {
                Client c = new Client(cfg(url));
                check(c.trusts(HOSTED_KID), url + " trusts the embedded key with nothing pinned");
            } catch (SawabonaException e) {
                check(false, url + " builds with nothing pinned (" + e.getMessage() + ")");
            }
        }
        for (String url : new String[]{SELF_HOSTED, "https://api.sawabona.dev.evil.example",
                "https://evil.api.sawabona.dev", "https://sawabona.dev"}) {
            String r = refusalFor(cfg(url));
            check(r != null && r.contains("no trust anchor"), url + " with nothing pinned is refused");
            // The refusal says how to fix it: pin the key, or the dev opt-in.
            check(r != null && r.contains("Config.trustedKeys") && r.contains("/api/v1/catalog/public-key")
                    && r.contains("Config.allowUnsignedFallback") && r.contains("refused in production"),
                    url + ": the refusal names both fixes");
            Client.Config dev = cfg(url);
            dev.allowUnsignedFallback = true;
            try {
                check(!new Client(dev).trusts(HOSTED_KID),
                        url + " with the dev opt-in builds, and still without the embedded key");
            } catch (SawabonaException e) {
                check(false, url + " with the dev opt-in builds (" + e.getMessage() + ")");
            }
        }
    }

    static void merging() {
        System.out.println("an explicit pin merges with the embedded key:");
        SignedEnvelopes other = new SignedEnvelopes("ed25519-test-1");
        Client.Config hosted = cfg(HOSTED);
        hosted.trustedKeys = other.pins();
        Client h = new Client(hosted);
        check(h.trusts(HOSTED_KID) && h.trusts("ed25519-test-1"), "hosted URL: the pin and the embedded key");

        Client.Config self = cfg(SELF_HOSTED);
        self.trustedKeys = other.pins();
        Client s = new Client(self);
        check(s.trusts("ed25519-test-1") && !s.trusts(HOSTED_KID), "another host: the pin alone");

        // A key the caller pins under the hosted kid is kept, not overwritten.
        SignedEnvelopes sameKid = new SignedEnvelopes(HOSTED_KID);
        Map<String,Object> envelope = sameKid.envelopeFor("lic-1", SLUG,
                SignedEnvelopes.deviceHashFor(SLUG), "chal-1", null, KEY);
        Client.Config pinned = cfg(HOSTED);
        pinned.trustedKeys = sameKid.pins();
        try {
            check(new Client(pinned).verifySigned(envelope, "chal-1", null, false) != null,
                    "a caller pin under the hosted kid is the one used");
        } catch (LicenseInvalidException e) {
            check(false, "a caller pin under the hosted kid is the one used (" + e.getMessage() + ")");
        }
        // Without that pin, the embedded key does not verify an envelope another
        // key signed under the hosted kid.
        boolean refused = false;
        try { new Client(cfg(HOSTED)).verifySigned(envelope, "chal-1", null, false); }
        catch (LicenseInvalidException e) { refused = true; }
        check(refused, "the embedded key refuses an envelope another key signed");
    }

    static void hostedRefusesUnsigned() {
        System.out.println("the hosted client refuses an unsigned online answer:");
        String why = null;
        try { new Client(cfg(HOSTED)).verifySigned(null, "chal-1", null, false); }
        catch (LicenseInvalidException e) { why = e.getMessage(); }
        check(why != null && why.contains("no signed entitlement"), "an answer with no envelope is a denial");
    }

    static void productionValues() {
        System.out.println("SAWABONA_ENVIRONMENT values:");
        for (String v : new String[]{"production", "prod", "staging", " Production ", "STAGING"}) {
            check(Client.isProductionValue(v), "'" + v + "' is production");
        }
        for (String v : new String[]{null, "", "   ", "development", "local", "test"}) {
            check(!Client.isProductionValue(v), "'" + v + "' is not production");
        }
    }

    // ---- the environment, read by a child JVM ----

    /** What one environment makes of each opt-in and of a client with no anchor. */
    static void environment() throws Exception {
        System.out.println("development opt-ins are refused in production, and only SAWABONA_ENVIRONMENT says so:");
        String[] optIns = {"allowUnsignedFallback", "allowInsecureOfflineCache", "allowInsecureHttp",
                "allowInsecureHttp-on-https"};
        for (String v : new String[]{"production", "prod", "staging", " Production "}) {
            Map<String,String> got = probe(Map.of("SAWABONA_ENVIRONMENT", v));
            for (String o : optIns) {
                String r = got.getOrDefault(o, "missing");
                String field = "Config." + o.replace("-on-https", "");
                check(r.startsWith("refused:") && r.contains(field) && r.contains("development-only"),
                        o + " is refused under SAWABONA_ENVIRONMENT='" + v + "': " + r);
            }
            check("accepted".equals(got.get("hosted")), "a hosted client builds under '" + v + "'");
            check(got.getOrDefault("no-anchor", "").startsWith("refused:"), "no anchor is refused under '" + v + "'");
        }
        Map<String,Map<String,String>> notProduction = new LinkedHashMap<>();
        notProduction.put("unset", Map.of());
        notProduction.put("SAWABONA_ENVIRONMENT=''", Map.of("SAWABONA_ENVIRONMENT", ""));
        notProduction.put("SAWABONA_ENVIRONMENT='   '", Map.of("SAWABONA_ENVIRONMENT", "   "));
        notProduction.put("SAWABONA_ENVIRONMENT=development", Map.of("SAWABONA_ENVIRONMENT", "development"));
        notProduction.put("ENVIRONMENT=production", Map.of("ENVIRONMENT", "production"));
        notProduction.put("NODE_ENV=production", Map.of("NODE_ENV", "production"));
        notProduction.put("blank SAWABONA_ENVIRONMENT, ENVIRONMENT=production",
                Map.of("SAWABONA_ENVIRONMENT", " ", "ENVIRONMENT", "production", "NODE_ENV", "production"));
        for (Map.Entry<String,Map<String,String>> e : notProduction.entrySet()) {
            Map<String,String> got = probe(e.getValue());
            for (String o : optIns) {
                check("accepted".equals(got.get(o)), o + " is accepted with " + e.getKey() + ": " + got.get(o));
            }
            // Strict does not depend on production.
            check(got.getOrDefault("no-anchor", "").startsWith("refused:"),
                    "no anchor is still refused with " + e.getKey());
        }
    }

    static Map<String,String> probe(Map<String,String> env) throws Exception {
        String java = ProcessHandle.current().info().command().orElse("java");
        ProcessBuilder pb = new ProcessBuilder(java, "--enable-preview", "-cp",
                System.getProperty("java.class.path"), TrustAnchorTest.class.getName(), PROBE);
        pb.environment().remove("SAWABONA_ENVIRONMENT");
        pb.environment().remove("ENVIRONMENT");
        pb.environment().remove("NODE_ENV");
        pb.environment().putAll(env);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        p.waitFor();
        Map<String,String> got = new LinkedHashMap<>();
        for (String line : out.split("\n")) {
            int bar = line.indexOf('|');
            if (bar > 0) got.put(line.substring(0, bar), line.substring(bar + 1).trim());
        }
        return got;
    }

    /** Run in the child JVM: one line per case, {@code name|accepted} or {@code name|refused: why}. */
    static void probeEnvironment() {
        Map<String,String> pin = new SignedEnvelopes("ed25519-test-1").pins();
        Map<String,Client.Config> cases = new LinkedHashMap<>();
        Client.Config c = cfg(HOSTED);
        c.allowUnsignedFallback = true;
        cases.put("allowUnsignedFallback", c);
        c = cfg(HOSTED);
        c.allowInsecureOfflineCache = true;
        cases.put("allowInsecureOfflineCache", c);
        c = cfg("http://127.0.0.1:8080");
        c.trustedKeys = pin;
        c.allowInsecureHttp = true;
        cases.put("allowInsecureHttp", c);
        c = cfg(HOSTED);
        c.allowInsecureHttp = true;   // refused in production whatever the URL
        cases.put("allowInsecureHttp-on-https", c);
        cases.put("hosted", cfg(HOSTED));
        cases.put("no-anchor", cfg(SELF_HOSTED));
        for (Map.Entry<String,Client.Config> e : cases.entrySet()) {
            String r = refusalFor(e.getValue());
            System.out.println(e.getKey() + "|" + (r == null ? "accepted" : "refused: " + r));
        }
    }
}
