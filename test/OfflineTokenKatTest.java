package dev.sawabona.sdk;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The offline-token Known-Answer Test, shared with every SDK and checked
 * against the engine's signer: {@code ../sawabona/docs/security/offline_token_kat.json},
 * read from the engine's checkout beside this repository, never transcribed.
 *
 * Standalone: no native kernel, no client, no network. Run from the
 * repository root, as the Makefile does.
 */
public class OfflineTokenKatTest {
    static final Path KAT = Path.of("..", "sawabona", "docs", "security", "offline_token_kat.json");

    static int fails = 0;

    static void check(boolean cond, String msg) {
        if (!cond) { System.out.println("FAIL: " + msg); fails++; }
        else { System.out.println("ok: " + msg); }
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> kat() {
        String raw;
        try {
            raw = Files.readString(KAT, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new AssertionError("the offline-token KAT is not at " + KAT.toAbsolutePath()
                    + ": " + e + ". It is the engine's; check out kionowo/sawabona beside this repository.");
        }
        return (Map<String, Object>) Json.parse(raw);
    }

    static Entitlement.TrustedKeys keys(Map<String, Object> kat) {
        return new Entitlement.TrustedKeys().withKey((String) kat.get("kid"), (String) kat.get("pubkey_b64"));
    }

    static byte[] envelopeBytes(Map<String, Object> c) {
        if (c.containsKey("envelope_b64")) {
            return java.util.Base64.getDecoder().decode((String) c.get("envelope_b64"));
        }
        String text = c.containsKey("envelope_text")
                ? (String) c.get("envelope_text")
                : Json.write(c.get("envelope"));
        return text.getBytes(StandardCharsets.UTF_8);
    }

    static OfflineLicence run(Map<String, Object> c, Entitlement.TrustedKeys keys) {
        return OfflineToken.verifyOfflineToken(envelopeBytes(c), keys,
                (String) c.get("product_slug"), Instant.ofEpochSecond((Long) c.get("now")));
    }

    static String refusal(Runnable r) {
        try { r.run(); return null; } catch (OfflineTokenRefused e) { return e.getReason(); }
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> cases(Map<String, Object> kat, String group) {
        return (List<Map<String, Object>>) kat.get(group);
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws IOException {
        Map<String, Object> kat = kat();
        Entitlement.TrustedKeys keys = keys(kat);

        check(((Long) kat.get("clock_skew_seconds")) == OfflineToken.CLOCK_SKEW_SECONDS,
                "the skew is the KAT's");

        List<Map<String, Object>> accepted = cases(kat, "accepted");
        check(!accepted.isEmpty(), "the KAT has accepted cases");
        for (Map<String, Object> c : accepted) {
            String name = (String) c.get("name");
            OfflineLicence l;
            try {
                l = run(c, keys);
            } catch (OfflineTokenRefused e) {
                check(false, name + ": refused " + e.getMessage());
                continue;
            }
            Map<String, Object> p = (Map<String, Object>) c.get("payload");
            check(kat.get("kid").equals(l.kid())
                    && p.get("license_id").equals(l.licenseId())
                    && p.get("license_key_hash").equals(l.licenseKeyHash())
                    && p.get("tenant_id").equals(l.tenantId())
                    && p.get("product_slug").equals(l.productSlug())
                    && p.get("plan_slug").equals(l.planSlug())
                    && p.get("tier").equals(l.tier())
                    && p.get("issued_at").equals(l.issuedAt().toString())
                    && p.get("expires_at").equals(l.expiresAt().toString()),
                    name + ": payload recovered");
            Object scope = p.get("scope");
            check(scope == null ? l.scope() == null : scope.equals(l.scope()), name + ": scope recovered");
            Object metadata = p.get("metadata");
            check(metadata == null ? l.metadata().isEmpty() : metadata.equals(l.metadata()),
                    name + ": metadata recovered");
            Object quantity = p.get("quantity");
            check(quantity == null ? l.quantity() == null
                    : l.quantity() != null && ((Long) quantity).longValue() == l.quantity(),
                    name + ": quantity recovered");
            Object maxActivations = p.get("max_activations");
            check(maxActivations == null ? l.maxActivations() == null
                    : l.maxActivations() != null
                            && ((Long) maxActivations).longValue() == l.maxActivations(),
                    name + ": max_activations recovered");
            boolean unmodifiable;
            try { l.metadata().put("x", "y"); unmodifiable = false; }
            catch (UnsupportedOperationException e) { unmodifiable = true; }
            check(unmodifiable, name + ": metadata is unmodifiable");
        }

        List<Map<String, Object>> refused = cases(kat, "refused");
        List<String> used = new ArrayList<>();
        for (Map<String, Object> c : refused) {
            String want = (String) c.get("reason");
            used.add(want);
            String got = refusal(() -> run(c, keys));
            check(want.equals(got), c.get("name") + ": refused with " + want + " (got " + got + ")");
        }
        for (String code : OfflineToken.REFUSALS) {
            check(used.contains(code), "the KAT exercises " + code);
        }
        check(OfflineToken.REFUSALS.size() == 7, "seven codes");

        Map<String, Object> valid = accepted.get(0);
        byte[] big = new byte[OfflineToken.MAX_BYTES + 1];
        java.util.Arrays.fill(big, (byte) ' ');
        check(OfflineToken.UNREADABLE.equals(refusal(() -> OfflineToken.verifyOfflineToken(
                big, keys, "kat-product", Instant.EPOCH))), "an envelope over 64 KiB is unreadable");
        check(OfflineToken.UNKNOWN_KEY.equals(refusal(() -> run(valid, new Entitlement.TrustedKeys()))),
                "with no key pinned every token is refused");

        Instant expires = run(valid, keys).expiresAt();
        check(refusal(() -> OfflineToken.verifyOfflineToken(envelopeBytes(valid), keys,
                (String) valid.get("product_slug"), expires.minusMillis(500))) == null,
                "half a second before expiry is accepted");

        OfflineTokenRefused e = null;
        try { run(refused.get(0), keys); } catch (OfflineTokenRefused x) { e = x; }
        check(e instanceof SawabonaException && e.getMessage().endsWith("(" + e.getReason() + ")"),
                "the refusal is a SawabonaException whose message names its code");

        // An escaped pair is one character, not a lone surrogate.
        Object pair = Json.parseStrict("{\"word\":\"\\ud83d\\ude00\"}");
        check(Map.of("word", "\uD83D\uDE00").equals(pair), "an escaped surrogate pair is accepted");
        boolean reversedRefused;
        try { Json.parseStrict("{\"x\":\"\\ude00\\ud83d\"}"); reversedRefused = false; }
        catch (IllegalArgumentException x) { reversedRefused = true; }
        check(reversedRefused, "a low surrogate before its high one is refused");

        String readme = Files.readString(Path.of("README.md"), StandardCharsets.UTF_8);
        for (String code : OfflineToken.REFUSALS) {
            check(readme.contains("`" + code + "`"), "README.md lists " + code);
        }

        if (fails > 0) {
            System.out.println(fails + " FAILED");
            System.exit(1);
        }
        System.out.println("ALL OFFLINE TOKEN KAT TESTS PASSED");
    }
}
