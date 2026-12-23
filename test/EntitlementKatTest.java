package dev.sawabona.sdk;

import java.util.Map;

/**
 * Verification tests for the Ed25519 signed entitlement envelope.
 *
 * The KAT (Known-Answer Test) vector is the cross-impl parity anchor — the
 * exact same envelope + public key the engine and every other SDK verify
 * (see ../sawabona/docs/security/entitlement_kat.json).
 *
 * Standalone (no native kernel): exercises only Entitlement + Json + Cache +
 * Crypto, so it compiles and runs without building the FFI library.
 */
public class EntitlementKatTest {
    static final String PUBKEY = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";
    static final String KID = "ed25519-catalog-1";
    static final String PAYLOAD = "eyJzY2hlbWFfdmVyc2lvbiI6MSwidG9rZW5fdHlwZSI6ImVudGl0bGVtZW50X3YxIiwia2lkIjoiZWQyNTUxOS1jYXRhbG9nLTEiLCJsaWNlbnNlX2lkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEtMTExMTExMTExMTExIiwidGVuYW50X2lkIjoidGVuYW50LWFiYyIsInByb2R1Y3Rfc2x1ZyI6IndpZGdldCIsInBsYW4iOiJoYXJtb255IiwicGxhbl9uYW1lIjoiSGFybW9ueSIsImZlYXR1cmVzIjpbImhhcm1vbnkiXSwiZGV2aWNlX2hhc2giOiJkZXZpY2UtaGFzaC14eXoiLCJjaGFsbGVuZ2Vfbm9uY2UiOiJjaGFsbGVuZ2UtMTIzIiwianRpIjoianRpLTAwMDEiLCJpYXQiOjE3ODEyNTg0MDAsIm5iZiI6MTc4MTI1ODQwMCwiZXhwIjoxNzgxNDMxMjAwfQ==";
    static final String SIGNATURE = "DFLcY+1xz7AvafUgl4+L1b7FT4Fk4nSge4huX61HC7OTPzg9bbNIBVQiK4x2rv09KxtdHBs7ulPEQc8wAxfFBQ==";
    static final long IAT = 1781258400L;
    static final long EXP = 1781431200L;
    static final long NOW = IAT + 3600;

    static int fails = 0;

    static void check(boolean cond, String msg) {
        if (!cond) { System.out.println("FAIL: " + msg); fails++; }
        else { System.out.println("ok: " + msg); }
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> envelope() {
        return (Map<String, Object>) Json.parse(
            "{\"schema_version\":1,\"kid\":\"" + KID + "\",\"payload_b64\":\"" + PAYLOAD
                + "\",\"signature\":\"" + SIGNATURE + "\"}");
    }

    static Entitlement.TrustedKeys keys() {
        return Entitlement.TrustedKeys.fromPins(Map.of(KID, PUBKEY));
    }

    static boolean denied(Runnable r) {
        try { r.run(); return false; } catch (LicenseInvalidException e) { return true; }
    }

    public static void main(String[] args) {
        // 1. KAT verifies and recovers claims.
        Entitlement.Claims c = Entitlement.verify(envelope(), keys(), NOW);
        check("11111111-1111-1111-1111-111111111111".equals(c.licenseId()), "license_id");
        check("tenant-abc".equals(c.tenantId()) && "widget".equals(c.productSlug()), "tenant/product");
        check("harmony".equals(c.plan()) && "Harmony".equals(c.planName()), "plan/name");
        check(c.features().size() == 1 && "harmony".equals(c.features().get(0)), "features");
        check("device-hash-xyz".equals(c.deviceHash()), "device_hash");

        // 2. tampered payload denied.
        check(denied(() -> {
            Map<String, Object> env = envelope();
            String p = (String) env.get("payload_b64");
            char[] cs = p.toCharArray();
            cs[10] = cs[10] == 'B' ? 'A' : 'B';
            env.put("payload_b64", new String(cs));
            Entitlement.verify(env, keys(), NOW);
        }), "tampered payload denied");

        // 3. wrong key denied.
        check(denied(() -> Entitlement.verify(envelope(),
            Entitlement.TrustedKeys.fromPins(Map.of(KID, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")), NOW)),
            "wrong key denied");

        // 4. unknown kid denied.
        check(denied(() -> Entitlement.verify(envelope(),
            Entitlement.TrustedKeys.fromPins(Map.of("other-kid", PUBKEY)), NOW)), "unknown kid denied");

        // 5. empty keyset denied.
        check(denied(() -> Entitlement.verify(envelope(), new Entitlement.TrustedKeys(), NOW)),
            "empty keyset denied");

        // 6. expired denied.
        check(denied(() -> Entitlement.verify(envelope(), keys(), EXP + 1)), "expired denied");

        // 7. not yet valid denied.
        check(denied(() -> Entitlement.verify(envelope(), keys(), IAT - 1)), "not-yet-valid denied");

        // 8. schema mismatch denied.
        check(denied(() -> {
            Map<String, Object> env = envelope();
            env.put("schema_version", 2L);
            Entitlement.verify(env, keys(), NOW);
        }), "schema mismatch denied");

        // 9. non-object envelope denied.
        check(denied(() -> Entitlement.verify("nope", keys(), NOW)), "non-object denied");

        if (fails > 0) {
            System.out.println(fails + " FAILED");
            System.exit(1);
        }
        System.out.println("ALL ENTITLEMENT KAT TESTS PASSED");
    }
}
