package dev.sawabona.sdk;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Verifying an <b>offline licence token</b> with no network at all.
 *
 * <p>The engine issues it to {@code POST /api/v1/licenses/{id}/offline-token}
 * (an operator) or {@code POST /api/v1/licenses/self/offline-token} (the
 * holder, where the plan allows): one JSON envelope,
 * {@code {schema_version, payload_b64, signature, kid}}, whose
 * {@code signature} is Ed25519 over the decoded bytes of {@code payload_b64}.
 * The product owner's registered key signs it, or the engine's catalogue key
 * when the owner registered none; {@code kid} names which.
 *
 * <p>This class needs nothing but the bytes, the pinned keys and the time. It
 * touches neither {@link Client} nor the network.
 *
 * <p>The keys are the caller's, passed in code ({@link Entitlement.TrustedKeys}).
 * Never read them from a file or the environment the holder controls, and
 * never fetch them: on a machine the holder owns, a key the program obtains at
 * run time is no anchor.
 *
 * <p>Every Sawabona SDK runs the same checks in the same order, and all are
 * held to {@code sawabona/docs/security/offline_token_kat.json}.
 */
public final class OfflineToken {
    private OfflineToken() {}

    /** Envelope and payload {@code schema_version} this SDK reads. */
    public static final long SCHEMA_VERSION = 1;
    /** The payload's {@code token_type}. */
    public static final String TOKEN_TYPE = "offline_license_token_v1";
    /**
     * How far {@code now} may be before {@code issued_at} and still be
     * accepted: a machine clock a few minutes behind the engine's must not
     * refuse a fresh token.
     */
    public static final long CLOCK_SKEW_SECONDS = 300;
    /** The largest envelope read. An engine envelope is under 2 KiB. */
    public static final int MAX_BYTES = 64 * 1024;

    /**
     * Not an envelope this SDK can read: too large, not UTF-8 JSON, a key
     * written twice or a lone surrogate escape, a field missing or of the wrong type, bad base64, a payload that is not a JSON object, or
     * a timestamp that is not {@code YYYY-MM-DDTHH:MM:SSZ}.
     */
    public static final String UNREADABLE = "offline_token_unreadable";
    /** {@code kid} names no key the caller pinned. */
    public static final String UNKNOWN_KEY = "offline_token_unknown_key";
    /** The signature does not verify over the payload with that key. */
    public static final String SIGNATURE_INVALID = "offline_token_signature_invalid";
    /** A {@code schema_version} other than 1, or another {@code token_type}. */
    public static final String UNSUPPORTED = "offline_token_unsupported";
    /** The token is for another product. */
    public static final String WRONG_PRODUCT = "offline_token_wrong_product";
    /** {@code now} is more than {@link #CLOCK_SKEW_SECONDS} before {@code issued_at}. */
    public static final String NOT_YET_VALID = "offline_token_not_yet_valid";
    /** {@code now} is at or after {@code expires_at}. */
    public static final String EXPIRED = "offline_token_expired";

    /** Every refusal code, in the order the checks run. Never reworded once published. */
    public static final List<String> REFUSALS = List.of(
            UNREADABLE, UNKNOWN_KEY, SIGNATURE_INVALID, UNSUPPORTED,
            WRONG_PRODUCT, NOT_YET_VALID, EXPIRED);

    private static final List<String> PAYLOAD_STRINGS = List.of(
            "license_id", "license_key_hash", "tenant_id", "product_slug",
            "plan_slug", "tier", "issued_at", "expires_at");

    /**
     * Verify an offline token and return its payload.
     *
     * <p>{@code envelope} is the file's bytes. {@code productSlug} is the
     * product this build is. {@code now} is the current time; the machine's
     * clock is the only one an air-gapped site has.
     *
     * <p>The checks run in this order and the first failure is thrown as
     * {@link OfflineTokenRefused}: the envelope is readable, {@code kid} is
     * pinned, the signature verifies, the versions and type are this SDK's, the
     * payload is complete, the product matches, and {@code now} is inside
     * {@code [issued_at - 300 s, expires_at)}.
     */
    public static OfflineLicence verifyOfflineToken(byte[] envelope, Entitlement.TrustedKeys keys,
                                                    String productSlug, Instant now) {
        if (envelope.length > MAX_BYTES) {
            throw new OfflineTokenRefused(UNREADABLE,
                    "the token is " + envelope.length + " bytes, over the " + MAX_BYTES + " read");
        }
        Object envObj;
        try {
            envObj = Json.parseStrict(utf8(envelope));
        } catch (RuntimeException e) {
            throw new OfflineTokenRefused(UNREADABLE, "not an offline-token envelope: " + e.getMessage());
        }
        if (!(envObj instanceof Map<?, ?> env)
                || !(env.get("schema_version") instanceof Long envVersion)
                || envVersion < 0
                || !(env.get("payload_b64") instanceof String payloadB64)
                || !(env.get("signature") instanceof String signatureB64)
                || !(env.get("kid") instanceof String kid)) {
            throw new OfflineTokenRefused(UNREADABLE,
                    "not an offline-token envelope: schema_version, payload_b64, signature and kid are required");
        }

        byte[] payloadBytes = decode(payloadB64, "payload_b64");
        byte[] signature = decode(signatureB64, "signature");
        if (signature.length != 64) {
            throw new OfflineTokenRefused(UNREADABLE, "signature is not 64 bytes of base64");
        }

        PublicKey key = keys.get(kid);
        if (key == null) {
            throw new OfflineTokenRefused(UNKNOWN_KEY, "no pinned key for kid '" + kid + "'");
        }
        if (!signatureVerifies(key, payloadBytes, signature)) {
            throw new OfflineTokenRefused(SIGNATURE_INVALID,
                    "the signature does not verify with key '" + kid + "'");
        }

        Object payloadObj;
        try {
            payloadObj = Json.parseStrict(utf8(payloadBytes));
        } catch (RuntimeException e) {
            throw new OfflineTokenRefused(UNREADABLE, "the signed payload is not a token: " + e.getMessage());
        }
        if (!(payloadObj instanceof Map<?, ?> payload)
                || !payload.containsKey("schema_version")
                || !payload.containsKey("token_type")) {
            throw new OfflineTokenRefused(UNREADABLE, "the signed payload is not a token");
        }
        Object version = payload.get("schema_version");
        if (envVersion != SCHEMA_VERSION
                || !(version instanceof Long v && v == SCHEMA_VERSION)) {
            throw new OfflineTokenRefused(UNSUPPORTED,
                    "schema_version " + envVersion + " / " + version
                            + " (this SDK reads " + SCHEMA_VERSION + ")");
        }
        if (!TOKEN_TYPE.equals(payload.get("token_type"))) {
            throw new OfflineTokenRefused(UNSUPPORTED,
                    "token_type " + payload.get("token_type") + " is not " + TOKEN_TYPE);
        }

        List<String> missing = new ArrayList<>();
        for (String field : PAYLOAD_STRINGS) {
            if (!(payload.get(field) instanceof String)) missing.add(field);
        }
        List<String> scope = scope(payload.get("scope"));
        if (payload.get("scope") != null && scope == null) missing.add("scope");
        Map<String, String> metadata = metadata(payload.get("metadata"));
        if (metadata == null) missing.add("metadata");
        Object quantityValue = payload.get("quantity");
        Integer quantity = count(quantityValue);
        if (quantityValue != null && quantity == null) missing.add("quantity");
        Object maxActivationsValue = payload.get("max_activations");
        Integer maxActivations = count(maxActivationsValue);
        if (maxActivationsValue != null && maxActivations == null) missing.add("max_activations");
        if (!missing.isEmpty()) {
            throw new OfflineTokenRefused(UNREADABLE,
                    "the signed payload is incomplete: " + String.join(", ", missing));
        }
        String issuedText = (String) payload.get("issued_at");
        String expiresText = (String) payload.get("expires_at");
        Instant issuedAt = utc(issuedText, "issued_at");
        Instant expiresAt = utc(expiresText, "expires_at");

        String tokenProduct = (String) payload.get("product_slug");
        if (!tokenProduct.equals(productSlug)) {
            throw new OfflineTokenRefused(WRONG_PRODUCT,
                    "the token is for '" + tokenProduct + "', this is '" + productSlug + "'");
        }
        if (now.isBefore(issuedAt.minusSeconds(CLOCK_SKEW_SECONDS))) {
            throw new OfflineTokenRefused(NOT_YET_VALID,
                    "the token is valid from " + issuedText + "; check this machine's clock");
        }
        if (!now.isBefore(expiresAt)) {
            throw new OfflineTokenRefused(EXPIRED, "the token expired at " + expiresText);
        }

        return new OfflineLicence(
                kid,
                (String) payload.get("license_id"),
                (String) payload.get("license_key_hash"),
                (String) payload.get("tenant_id"),
                tokenProduct,
                (String) payload.get("plan_slug"),
                (String) payload.get("tier"),
                issuedAt,
                expiresAt,
                scope,
                metadata,
                quantity,
                maxActivations);
    }

    /**
     * A count read the way {@code quantity} and {@code max_activations} are: a whole number
     * from 1 to {@link Integer#MAX_VALUE}, or null. The caller tells absent from unreadable.
     */
    private static Integer count(Object value) {
        return value instanceof Long n && n >= 1 && n <= Integer.MAX_VALUE
                ? Integer.valueOf(n.intValue()) : null;
    }

    /** UTF-8, refusing malformed input rather than replacing it. */
    private static String utf8(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("not UTF-8");
        }
    }

    /**
     * Standard base64 with its padding, in its canonical form: re-encoding the
     * bytes must give the same string back, so unused trailing bits are zero.
     */
    private static byte[] decode(String value, String what) {
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw new OfflineTokenRefused(UNREADABLE, what + " is not base64");
        }
        if (!Base64.getEncoder().encodeToString(bytes).equals(value)) {
            throw new OfflineTokenRefused(UNREADABLE, what + " is not canonical base64");
        }
        return bytes;
    }

    private static boolean signatureVerifies(PublicKey key, byte[] payload, byte[] signature) {
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(key);
            s.update(payload);
            return s.verify(signature);
        } catch (GeneralSecurityException e) {
            // A signature the JDK cannot even decode does not verify either.
            return false;
        }
    }

    /** A list of strings, or null when the value is absent, null or anything else. */
    private static List<String> scope(Object value) {
        if (!(value instanceof List<?> list)) return null;
        List<String> words = new ArrayList<>(list.size());
        for (Object word : list) {
            if (!(word instanceof String s)) return null;
            words.add(s);
        }
        return words;
    }

    /**
     * An object of strings; an empty map when the value is absent or null, and
     * null when it is anything else.
     */
    private static Map<String, String> metadata(Object value) {
        if (value == null) return Map.of();
        if (!(value instanceof Map<?, ?> map)) return null;
        Map<String, String> entries = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : map.entrySet()) {
            if (!(e.getValue() instanceof String v)) return null;
            entries.put((String) e.getKey(), v);
        }
        return entries;
    }

    /** {@code YYYY-MM-DDTHH:MM:SSZ}, the one form the engine writes; years 0001 to 9999. */
    private static Instant utc(String s, String what) {
        Long seconds = parseUtc(s);
        if (seconds == null) {
            throw new OfflineTokenRefused(UNREADABLE, what + " '" + s + "' is not YYYY-MM-DDTHH:MM:SSZ");
        }
        return Instant.ofEpochSecond(seconds);
    }

    private static Long parseUtc(String s) {
        if (s.length() != 20
                || s.charAt(4) != '-' || s.charAt(7) != '-' || s.charAt(10) != 'T'
                || s.charAt(13) != ':' || s.charAt(16) != ':' || s.charAt(19) != 'Z') {
            return null;
        }
        long y = digits(s, 0, 4), m = digits(s, 5, 7), d = digits(s, 8, 10);
        long hh = digits(s, 11, 13), mm = digits(s, 14, 16), ss = digits(s, 17, 19);
        if (y < 1 || m < 0 || d < 0 || hh < 0 || mm < 0 || ss < 0) return null;
        boolean leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        int[] monthDays = {31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        if (m < 1 || m > 12 || d < 1 || d > monthDays[(int) m - 1] || hh > 23 || mm > 59 || ss > 59) {
            return null;
        }
        // Days from the civil date (Howard Hinnant's algorithm), as the Rust SDK does.
        long yy = m <= 2 ? y - 1 : y;
        long mo = m <= 2 ? m + 9 : m - 3;
        long era = Math.floorDiv(yy, 400);
        long yoe = yy - era * 400;
        long doy = (153 * mo + 2) / 5 + d - 1;
        long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        long days = era * 146_097 + doe - 719_468;
        return days * 86_400 + hh * 3_600 + mm * 60 + ss;
    }

    /** The ASCII digits in {@code [from, to)} as a number, or -1 when one is not a digit. */
    private static long digits(String s, int from, int to) {
        long n = 0;
        for (int i = from; i < to; i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') return -1;
            n = n * 10 + (c - '0');
        }
        return n;
    }
}
