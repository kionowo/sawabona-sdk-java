package dev.sawabona.sdk;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Mints Ed25519 entitlement envelopes for the tests, the way the engine does.
 *
 * A test that only ever sees the one golden envelope cannot ask what happens
 * when a claim is wrong — every refusal in comment 2 needs an envelope that is
 * perfectly signed and yet not ours.
 */
final class SignedEnvelopes {
    final String kid;
    private final KeyPair kp;

    SignedEnvelopes(String kid) {
        this.kid = kid;
        try {
            this.kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /** A signer derived from a fixed 32-byte seed — the shared conformance
     *  vectors' {@code signing_seed_hex}. Ed25519 is deterministic, so the same
     *  seed and payload give the same signature in every SDK. */
    SignedEnvelopes(String kid, String seedHex) {
        this.kid = kid;
        try {
            byte[] seed = java.util.HexFormat.of().parseHex(seedHex);
            java.security.KeyFactory kf = java.security.KeyFactory.getInstance("Ed25519");
            java.security.PrivateKey priv = kf.generatePrivate(new java.security.spec.EdECPrivateKeySpec(
                    java.security.spec.NamedParameterSpec.ED25519, seed));
            // The JDK does not derive a public key from a private one; sign with
            // the seed and let publicKeyB64 fail loudly if anyone asks.
            this.kp = new KeyPair(null, priv);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /** The 32 raw bytes, base64 — the shape {@code TrustedKeys} pins (the JDK
     *  hands out an X.509 SubjectPublicKeyInfo, whose tail is the raw key). */
    String publicKeyB64() {
        byte[] enc = kp.getPublic().getEncoded();
        return Base64.getEncoder().encodeToString(Arrays.copyOfRange(enc, enc.length - 32, enc.length));
    }

    Map<String,String> pins() {
        Map<String,String> m = new LinkedHashMap<>();
        m.put(kid, publicKeyB64());
        return m;
    }

    /** The device hash the client derives for {@code slug} on this machine. */
    static String deviceHashFor(String slug) {
        String host;
        try { host = InetAddress.getLocalHost().getHostName(); } catch (Exception e) { host = "unknown"; }
        return Crypto.sha256Hex((slug + ":" + host).getBytes(StandardCharsets.UTF_8));
    }

    /** {name: value}, where a null value is the engine signing "unlimited". */
    static Map<String,Object> limit(String name, Long value) {
        Map<String,Object> m = new LinkedHashMap<>();
        m.put(name, value);
        return m;
    }

    /** A payload with every identity claim filled; each argument can spoil one.
     *  {@code limits} null means the engine signed no allowance at all. The
     *  licence-key binding is the one for {@code licenseKey}; null omits it,
     *  which is the envelope an engine that does not sign the field yet
     *  produces. */
    Map<String,Object> claims(String licenseId, String productSlug, String deviceHash,
                              String challengeNonce, Map<String,Object> limits,
                              String licenseKey) {
        long now = System.currentTimeMillis() / 1000L;
        Map<String,Object> p = new LinkedHashMap<>();
        p.put("schema_version", 1);
        p.put("token_type", "entitlement_v1");
        p.put("kid", kid);
        p.put("license_id", licenseId);
        p.put("tenant_id", "tenant-abc");
        p.put("product_slug", productSlug);
        p.put("features", new ArrayList<Object>());
        if (deviceHash != null) p.put("device_hash", deviceHash);
        if (challengeNonce != null) p.put("challenge_nonce", challengeNonce);
        if (licenseKey != null) p.put("license_key_digest", Entitlement.licenseKeyDigest(licenseKey));
        if (limits != null) {
            Map<String,Object> ent = new LinkedHashMap<>();
            ent.put("features", new ArrayList<Object>());
            ent.put("limits", limits);
            p.put("entitlements", ent);
        }
        p.put("jti", "jti-1");
        p.put("iat", now);
        p.put("nbf", now);
        p.put("exp", now + 3600);
        return p;
    }

    /** Sign a payload into the envelope shape the SDK verifies. */
    Map<String,Object> envelope(Map<String,Object> payload) {
        byte[] raw = Json.write(payload).getBytes(StandardCharsets.UTF_8);
        byte[] sig;
        try {
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(kp.getPrivate());
            s.update(raw);
            sig = s.sign();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
        Map<String,Object> env = new LinkedHashMap<>();
        env.put("schema_version", 1);
        env.put("kid", kid);
        env.put("payload_b64", Base64.getEncoder().encodeToString(raw));
        env.put("signature", Base64.getEncoder().encodeToString(sig));
        return env;
    }

    Map<String,Object> envelopeFor(String licenseId, String productSlug, String deviceHash,
                                   String challengeNonce, Map<String,Object> limits,
                                   String licenseKey) {
        return envelope(claims(licenseId, productSlug, deviceHash, challengeNonce, limits, licenseKey));
    }
}
