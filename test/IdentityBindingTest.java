package dev.sawabona.sdk;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A valid signature is not an answer to "is this MY entitlement",
 * and the quota is what the engine SIGNED.
 *
 * The engine signs who the entitlement is for: the licence, the product, the
 * machine, and the challenge it answers. Only {@code device_hash} was compared,
 * and only when present — so an envelope signed without one worked on every
 * machine at once, and one lifted from another licence's cache file verified
 * perfectly and was served.
 *
 * The quota told the same story from the other side: it came from the cache
 * file's own {@code quota}, and that file is sealed with a key derivable on
 * this machine — the person being limited could raise their own limit.
 */
public final class IdentityBindingTest {

    private static final String SLUG = "demo";
    private static final String LICENSE_KEY = "IDENTITY-TEST-KEY";
    private static final String OURS = "22222222-2222-2222-2222-222222222222";
    private static final String UNREACHABLE = "http://127.0.0.1:9/";

    private static int fails = 0;

    private static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    /** A sealed entry carrying {@code envelope}, written for {@code entryLicenseId}. */
    private static Path seed(Map<String,Object> envelope, String entryLicenseId, long cachedQuota)
            throws Exception {
        Path dir = Files.createTempDirectory("sawabona-java-identity");
        Map<String,Object> inner = new LinkedHashMap<>();
        inner.put("token", "seed-token");
        inner.put("features", new ArrayList<Object>());
        inner.put("expires_at", "");
        if (cachedQuota > 0) inner.put("quota", cachedQuota);
        inner.put("usage_deltas", new LinkedHashMap<String,Object>());
        inner.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
        inner.put("license_id", entryLicenseId);
        inner.put("signed_entitlement", envelope);
        new Cache(dir.toString(), LICENSE_KEY, SignedEnvelopes.deviceHashFor(SLUG), 1_000_000).save(inner);
        return dir;
    }

    private static Client client(Path dir, Map<String,String> pins) {
        Client.Config cfg = new Client.Config();
        cfg.serverUrl = UNREACHABLE;
        cfg.allowInsecureHttp = true;  // loopback, and nothing answers on it
        cfg.licenseKey = LICENSE_KEY;
        cfg.productSlug = SLUG;
        cfg.cacheDir = dir.toString();
        cfg.trustedKeys = pins;
        cfg.retryAttempts = 1;
        cfg.timeoutSeconds = 2;
        return new Client(cfg);
    }

    /** Does the offline fallback serve this entry at all? */
    private static boolean serves(Client c) {
        try {
            Client.Validation v = c.validate();
            return v != null && v.valid();
        } catch (Exception e) {
            return false;
        }
    }

    public static void main(String[] args) throws Exception {
        System.out.println("identity binding + signed quota (comments 2 and 6):");
        SignedEnvelopes mint = new SignedEnvelopes("ed25519-identity-test");
        String dh = SignedEnvelopes.deviceHashFor(SLUG);
        Map<String,String> pins = mint.pins();

        // The quota stands on the signed limit, whatever the cache file says.
        Path d = seed(mint.envelopeFor(OURS, SLUG, dh, null, SignedEnvelopes.limit("api_calls_month", 10L), LICENSE_KEY),
                OURS, 1_000_000_000L);
        Client c = client(d, pins);
        check(c.checkQuota("api_call", 10), "10 units are within the signed limit of 10");
        check(!c.checkQuota("api_call", 11), "the cached quota did not decide the answer — it is not signed");
        check(!c.checkQuota("exports", 1), "an event with no signed limit fails closed");
        check(serves(c), "control: our own entitlement IS served offline");

        d = seed(mint.envelopeFor(OURS, SLUG, dh, null, SignedEnvelopes.limit("api_calls_month", null), LICENSE_KEY), OURS, 0);
        check(client(d, pins).checkQuota("api_call", 1_000_000), "a limit signed as null is unlimited");

        d = seed(mint.envelopeFor(OURS, SLUG, dh, null, null, LICENSE_KEY), OURS, 1_000_000_000L);
        check(!client(d, pins).checkQuota("api_call", 1),
                "a cached quota with nothing signed behind it grants nothing");

        // An entitlement that is not ours is refused, however valid its signature.
        Map<String,Object> tenUnits = SignedEnvelopes.limit("api_calls_month", 10L);
        Object[][] notOurs = {
            {"another product", mint.envelopeFor(OURS, "someone-else", dh, null, tenUnits, LICENSE_KEY)},
            {"another machine", mint.envelopeFor(OURS, SLUG, "somebody-elses-machine", null, tenUnits, LICENSE_KEY)},
            {"no machine", mint.envelopeFor(OURS, SLUG, null, null, tenUnits, LICENSE_KEY)},
            {"another licence", mint.envelopeFor("99999999-9999-9999-9999-999999999999", SLUG, dh, null, tenUnits, LICENSE_KEY)},
        };
        for (Object[] row : notOurs) {
            String what = (String) row[0];
            @SuppressWarnings("unchecked")
            Map<String,Object> env = (Map<String,Object>) row[1];
            Path dd = seed(env, OURS, 0);
            Client cc = client(dd, pins);
            check(!cc.checkQuota("api_call", 1), "an entitlement for " + what + " is not served");
            check(!serves(cc), "an entitlement for " + what + " is not an offline fallback");
        }

        // The entitlement names the licence KEY it was issued for.
        //
        // An envelope taken from another customer's cache and dropped in here
        // carries a real signature, this product, this machine, and a licence id
        // copied out of the same file — so every comparison above passes. The one
        // thing it cannot carry is a digest of the key THIS client is configured
        // with, which is what refuses it.
        final String OTHER_KEY = "IDENTITY-TEST-KEY-OF-SOMEBODY-ELSE";
        Path t = seed(mint.envelopeFor(OURS, SLUG, dh, null, tenUnits, OTHER_KEY), OURS, 0);
        Client tc = client(t, pins);
        check(!tc.checkQuota("api_call", 1), "an envelope issued for another licence key is not served");
        check(!serves(tc), "an envelope issued for another licence key is not an offline fallback");

        // The engine that does not sign the field yet: refused OFFLINE, because
        // the only other anchor there is the cache document, which is local.
        Path u = seed(mint.envelopeFor(OURS, SLUG, dh, null, tenUnits, null), OURS, 0);
        Client uc = client(u, pins);
        check(!uc.checkQuota("api_call", 1), "an offline envelope with no licence-key binding is not served");
        check(!serves(uc), "an offline envelope with no licence-key binding is not an offline fallback");

        check(!Entitlement.licenseKeyDigest(LICENSE_KEY).equals(
                      Crypto.sha256Hex(LICENSE_KEY.getBytes(java.nio.charset.StandardCharsets.UTF_8))),
                "the digest is not the engine's stored credential hash");
        check(!Entitlement.licenseKeyDigest(LICENSE_KEY).equals(Entitlement.licenseKeyDigest(OTHER_KEY)),
                "two keys do not share a digest");

        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }
}
