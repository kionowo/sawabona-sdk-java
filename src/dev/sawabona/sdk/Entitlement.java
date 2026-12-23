package dev.sawabona.sdk;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Client-side verification of the Ed25519 <b>signed entitlement</b> envelope.
 *
 * <p>The validation response carries two integrity artifacts:
 * <ul>
 *   <li>{@code token} — an HS256 JWT. <i>Symmetric</i>: only the server can
 *       verify it; this client has no secret and trusts TLS online.</li>
 *   <li>{@code signed_entitlement} — an Ed25519-signed envelope. <i>Asymmetric</i>:
 *       this client verifies it against a build-time-pinned public key. The real
 *       integrity anchor.</li>
 * </ul>
 *
 * <p>The verifier runs both online AND on cache load — verifying a cached
 * envelope is what closes the forgeable-offline-cache-seal gap.
 *
 * <p>There is deliberately no {@code alg} field: the algorithm is fixed
 * Ed25519, which removes the JWT algorithm-confusion attack surface. Uses the
 * JDK's built-in EdDSA (no third-party dependency).
 */
public final class Entitlement {

    public static final int SCHEMA_VERSION = 1;
    public static final String TOKEN_TYPE = "entitlement_v1";

    /**
     * Domain separator for {@link #licenseKeyDigest}. A separator, and not a
     * bare {@code sha256(key)}, so the value compared here is not the same
     * string as the {@code key_hash} the engine stores: the digest sits in an
     * artifact the licence holder keeps on disk and must not double as the
     * stored credential hash.
     */
    public static final String LICENSE_KEY_BINDING_DOMAIN = "sawabona-entitlement-key-binding:v1:";

    /**
     * The digest binding a signed entitlement to the licence key presented.
     *
     * <p>Every other identity claim names something the holder can also read off
     * somebody else's envelope. The {@code license_id} a cached envelope was
     * compared against came out of the cache file beside it, and that file is
     * written locally — so an envelope lifted from another licence's cache,
     * copied with its {@code license_id} line, verified perfectly and was
     * served. This digest is derived from the key the client is
     * <b>configured</b> with, so a transplanted envelope names a key the client
     * does not hold.
     *
     * <p>Every SDK computes the same string: lowercase hex SHA-256 over
     * {@link #LICENSE_KEY_BINDING_DOMAIN} concatenated with the licence key.
     */
    public static String licenseKeyDigest(String licenseKey) {
        return Crypto.sha256Hex(
                (LICENSE_KEY_BINDING_DOMAIN + licenseKey).getBytes(StandardCharsets.UTF_8));
    }

    private Entitlement() {}

    /** The signed claims recovered from a verified payload. */
    public record Claims(int schemaVersion, String tokenType, String kid, String licenseId,
                         String tenantId, String productSlug, String plan, String tier,
                         String planName,
                         List<String> features, String deviceHash, String challengeNonce,
                         /** Binds the envelope to the licence KEY, not merely the licence
                          * row's id. Null only on envelopes signed before the field
                          * existed — an offline envelope without it is refused. */
                         String licenseKeyDigest,
                         String jti, long iat, long nbf, long exp,
                         /** The SIGNED allowance: {@code {features: [...], limits: {name: n|null}}}.
                          * Null when the engine signed none — which a caller must read as
                          * "no allowance", never as "unlimited". */
                         Map<String,Object> entitlements) {}

    /**
     * A set of pinned {@code {kid -> public key}} trust anchors. Pin the
     * publisher's key(s) at build/init time; ship more than one to allow
     * rotation. Never fetch the key from the server — when the adversary is the
     * client operator, a fetched key is no trust anchor.
     */
    public static final class TrustedKeys {
        private final Map<String, PublicKey> keys = new HashMap<>();

        public TrustedKeys withKey(String kid, String publicKeyB64) {
            byte[] raw;
            try {
                raw = Base64.getDecoder().decode(publicKeyB64);
            } catch (IllegalArgumentException e) {
                throw new LicenseInvalidException("bad pinned key base64: " + e.getMessage());
            }
            if (raw.length != 32) {
                throw new LicenseInvalidException("pinned Ed25519 key must be 32 bytes, got " + raw.length);
            }
            try {
                byte[] der = spkiWrap(raw);
                PublicKey pk = KeyFactory.getInstance("Ed25519")
                        .generatePublic(new X509EncodedKeySpec(der));
                keys.put(kid, pk);
            } catch (GeneralSecurityException e) {
                throw new LicenseInvalidException("invalid pinned Ed25519 key: " + e.getMessage());
            }
            return this;
        }

        public static TrustedKeys fromPins(Map<String, String> pins) {
            TrustedKeys tk = new TrustedKeys();
            if (pins != null) {
                for (Map.Entry<String, String> e : pins.entrySet()) {
                    tk.withKey(e.getKey(), e.getValue());
                }
            }
            return tk;
        }

        public boolean isEmpty() { return keys.isEmpty(); }

        PublicKey get(String kid) { return keys.get(kid); }
    }

    // Fixed 12-byte SPKI header for an Ed25519 public key; the raw 32-byte key
    // follows. Lets KeyFactory import a bare Ed25519 public key.
    private static final byte[] SPKI_PREFIX = hexToBytes("302a300506032b6570032100");

    private static byte[] spkiWrap(byte[] raw32) {
        byte[] der = new byte[SPKI_PREFIX.length + raw32.length];
        System.arraycopy(SPKI_PREFIX, 0, der, 0, SPKI_PREFIX.length);
        System.arraycopy(raw32, 0, der, SPKI_PREFIX.length, raw32.length);
        return der;
    }

    /**
     * Verify a signed-entitlement envelope (a parsed JSON object) and return
     * its claims. <b>Every</b> failure throws {@link LicenseInvalidException} —
     * an authoritative denial. Callers MUST NOT fall back to the unsigned body
     * or a cached value on error. {@code nowSeconds} is unix time in seconds.
     */
    @SuppressWarnings("unchecked")
    public static Claims verify(Object envelopeObj, TrustedKeys keys, long nowSeconds) {
        if (!(envelopeObj instanceof Map)) {
            throw new LicenseInvalidException("entitlement envelope is not an object");
        }
        Map<String, Object> env = (Map<String, Object>) envelopeObj;

        if (Cache.asLong(env.get("schema_version"), -1) != SCHEMA_VERSION) {
            throw new LicenseInvalidException(
                    "unsupported entitlement schema_version " + env.get("schema_version")
                            + " (this SDK speaks " + SCHEMA_VERSION + ")");
        }

        Object kidO = env.get("kid");
        String kid = kidO instanceof String ? (String) kidO : null;
        PublicKey pub = kid != null ? keys.get(kid) : null;
        if (pub == null) {
            // Unknown kid -> denial (never "skip the check").
            throw new LicenseInvalidException("no pinned public key for kid " + kid);
        }

        if (!(env.get("payload_b64") instanceof String payloadB64)
                || !(env.get("signature") instanceof String signatureB64)) {
            throw new LicenseInvalidException("malformed entitlement envelope");
        }

        byte[] payload, sig;
        try {
            payload = Base64.getDecoder().decode(payloadB64);
            sig = Base64.getDecoder().decode(signatureB64);
        } catch (IllegalArgumentException e) {
            throw new LicenseInvalidException("malformed entitlement envelope: " + e.getMessage());
        }

        boolean ok;
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initVerify(pub);
            s.update(payload);
            ok = s.verify(sig);
        } catch (GeneralSecurityException e) {
            throw new LicenseInvalidException("entitlement verification error: " + e.getMessage());
        }
        if (!ok) {
            throw new LicenseInvalidException("entitlement signature verification failed");
        }

        Object payloadObj = Json.parse(new String(payload, StandardCharsets.UTF_8));
        if (!(payloadObj instanceof Map)) {
            throw new LicenseInvalidException("entitlement payload is not an object");
        }
        Map<String, Object> p = (Map<String, Object>) payloadObj;

        // The signed copies are authoritative — reject a swapped envelope.
        if (Cache.asLong(p.get("schema_version"), -1) != SCHEMA_VERSION) {
            throw new LicenseInvalidException("entitlement schema_version mismatch");
        }
        if (!kid.equals(p.get("kid"))) {
            throw new LicenseInvalidException("entitlement kid mismatch between envelope and signed payload");
        }
        if (!TOKEN_TYPE.equals(p.get("token_type"))) {
            throw new LicenseInvalidException("unexpected entitlement token_type " + p.get("token_type"));
        }

        Claims claims = new Claims(
                (int) Cache.asLong(p.get("schema_version"), 0),
                (String) p.get("token_type"),
                (String) p.get("kid"),
                (String) p.get("license_id"),
                (String) p.get("tenant_id"),
                (String) p.get("product_slug"),
                (String) p.get("plan"),
                (String) p.get("tier"),
                (String) p.get("plan_name"),
                Cache.asStrList(p.get("features")),
                (String) p.get("device_hash"),
                (String) p.get("challenge_nonce"),
                (String) p.get("license_key_digest"),
                (String) p.get("jti"),
                Cache.asLong(p.get("iat"), 0),
                Cache.asLong(p.get("nbf"), 0),
                Cache.asLong(p.get("exp"), 0),
                p.get("entitlements") instanceof Map<?,?> ent ? castClaimMap(ent) : null);

        // Authenticity != currency: enforce the temporal window. Reject an
        // expired entitlement even within an offline grace window.
        if (nowSeconds < claims.nbf()) {
            throw new LicenseInvalidException(
                    "entitlement not yet valid (nbf=" + claims.nbf() + ", now=" + nowSeconds + ")");
        }
        if (nowSeconds >= claims.exp()) {
            throw new LicenseInvalidException(
                    "entitlement expired (exp=" + claims.exp() + ", now=" + nowSeconds + ")");
        }

        return claims;
    }

    @SuppressWarnings("unchecked")
    private static Map<String,Object> castClaimMap(Map<?,?> m) { return (Map<String,Object>) m; }

    private static byte[] hexToBytes(String hex) {
        int n = hex.length() / 2;
        byte[] out = new byte[n];
        for (int i = 0; i < n; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }
}
