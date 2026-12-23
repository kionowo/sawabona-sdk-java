package dev.sawabona.sdk;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * The shared conformance vectors, run against this SDK.
 *
 * <p>Every Sawabona SDK runs the same file — the engine's
 * {@code tests/conformance/sawabona-sdk/vectors.json}, read and not copied,
 * because a copy passes after the contract moves. {@code SAWABONA_VECTORS}
 * points at it for a CI job that lays the repositories out differently.
 *
 * <p>Three behaviours, all three previously checked by scanning this source for
 * a word: does the file contain {@code proof_version}, does it contain
 * {@code licenseKeyDigest}. A constant defined and never used passes that. A
 * field parsed and thrown away passes that.
 *
 * <p>These drive the public {@code validate()} against controlled responses.
 * Missing vectors FAIL rather than skip: a conformance test that passes because
 * it could not find its input is the shape this replaces.
 */
public final class ConformanceTest {

    private static int failures = 0;

    static void check(boolean ok, String what) {
        System.out.println((ok ? "  ok: " : "  FAIL: ") + what);
        if (!ok) failures++;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> vectors() throws IOException {
        String env = System.getenv("SAWABONA_VECTORS");
        Path path = env != null && !env.isEmpty()
                ? Path.of(env)
                : Path.of("..", "sawabona", "tests", "conformance", "sawabona-sdk", "vectors.json");
        if (!Files.isReadable(path)) {
            throw new IOException(
                    "the shared conformance vectors are not at " + path.toAbsolutePath()
                            + ". They live in the sawabona repository, checked out beside this one; set SAWABONA_VECTORS.");
        }
        Object parsed = Json.parse(Files.readString(path, StandardCharsets.UTF_8));
        return (Map<String, Object>) parsed;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> caseOf(Map<String, Object> v, String name) {
        return (Map<String, Object>) ((Map<String, Object>) v.get("cases")).get(name);
    }

    static String sha256Hex(String s) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        StringBuilder out = new StringBuilder();
        for (byte b : md.digest(s.getBytes(StandardCharsets.UTF_8))) {
            out.append(String.format("%02x", b));
        }
        return out.toString();
    }

    /** A server that answers the challenge, then whatever is queued for validate. */
    static HttpServer server(String challengeJson, int status, String validateJson,
                             StringBuilder submitted) throws IOException {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext("/api/v1/geometric-proof/challenge", ex -> {
            byte[] body = challengeJson.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        s.createContext("/api/v1/licenses/validate", ex -> {
            // What the client submitted — the version it answered in is the one
            // thing the proof-version case is about.
            submitted.append(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] body = validateJson.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(status, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        s.start();
        return s;
    }

    static Client clientFor(HttpServer s, Path dir, String licenseKey) {
        Client.Config cfg = new Client.Config();
        cfg.serverUrl = "http://127.0.0.1:" + s.getAddress().getPort();
        cfg.licenseKey = licenseKey;
        cfg.productSlug = "conformance";
        cfg.cacheDir = dir.toString();
        cfg.retryAttempts = 1;
        cfg.allowInsecureHttp = true;   // a loopback test server
        cfg.allowUnsignedFallback = true;
        return new Client(cfg);
    }

    /** One string, nine languages: a retyped separator is a digest matching nowhere. */
    @SuppressWarnings("unchecked")
    static void bindingDigestMatchesTheVectors(Map<String, Object> v) throws Exception {
        System.out.println("the binding digest is derived the way the vectors say:");
        Map<String, Object> accepted = caseOf(v, "an_entitlement_for_our_own_key_is_accepted");
        String key = (String) accepted.get("configured_license_key");
        String want = sha256Hex((String) v.get("license_key_binding_domain") + key);
        check(want.equals(Entitlement.licenseKeyDigest(key)),
                "licenseKeyDigest matches the vectors (got "
                        + Entitlement.licenseKeyDigest(key) + ")");
    }

    /**
     * The challenge says which version of the exchange is running.
     *
     * <p>Two shapes are correct — answer in that version, or refuse BECAUSE of
     * it. The third, answering silently in the version the client was built
     * with, is a protocol upgrade reported to the customer as an invalid licence.
     */
    static void proofVersionReachesTheProof(Map<String, Object> v) throws Exception {
        System.out.println("the advertised proof version reaches the proof, or is why it refused:");
        Map<String, Object> vector = caseOf(v, "proof_version_reaches_the_proof");
        String challenge = Json.write(vector.get("challenge"));
        long advertised = ((Number) ((Map<String, Object>) vector.get("expect"))
                .get("proof_version_used")).longValue();

        StringBuilder submitted = new StringBuilder();
        HttpServer s = server(challenge, 400,
                "{\"message\":\"stop here\",\"reason\":\"license_expired\"}", submitted);
        Path dir = Files.createTempDirectory("sawabona-java-conformance-pv");
        String refusal = null;
        try {
            clientFor(s, dir, "CONFORMANCE").validate();
        } catch (Exception e) {
            refusal = String.valueOf(e.getMessage());
        } finally {
            s.stop(0);
        }

        // And a cache that WOULD answer must not answer. A client too old to
        // speak the protocol serving from cache is the one outcome that hides
        // the only action an operator can take. This is the defect the same
        // case found in the Go SDK, where the message was lost as well.
        StringBuilder ignored2 = new StringBuilder();
        HttpServer s2 = server(challenge, 400,
                "{\"message\":\"stop here\"}", ignored2);
        Path dir2 = Files.createTempDirectory("sawabona-java-conformance-pv-cache");
        Client.Validation served = null;
        try {
            SawabonaTest.seedUnsignedCache(dir2.toString(), "CONFORMANCE", "conformance", "premium");
            Client.Config cfg = new Client.Config();
            cfg.serverUrl = "http://127.0.0.1:" + s2.getAddress().getPort();
            cfg.licenseKey = "CONFORMANCE";
            cfg.productSlug = "conformance";
            cfg.cacheDir = dir2.toString();
            cfg.allowInsecureHttp = true;
            cfg.allowUnsignedFallback = true;
            cfg.allowInsecureOfflineCache = true;  // the cache WOULD be served
            served = new Client(cfg).validate();
        } catch (Exception expected) {
            // Refusing is the correct outcome.
        } finally {
            s2.stop(0);
            SawabonaTest.deleteRecursive(dir2);
        }
        check(served == null,
                "a client that cannot speak the advertised version does not serve "
                        + "the cache instead of saying so");

        String body = submitted.toString();
        if (body.contains("proof_version")) {
            check(body.contains("\"proof_version\":" + advertised)
                            || body.contains("\"proof_version\": " + advertised),
                    "the submitted proof names version " + advertised);
        } else {
            check(refusal != null && (refusal.contains("proof")
                            || refusal.toLowerCase().contains("version")
                            || refusal.toLowerCase().contains("upgrade")),
                    "no proof carried the advertised version, and the refusal says why: "
                            + refusal);
        }
    }

    /**
     * license_expired, license_revoked and license_pending_activation share HTTP
     * 400 and call for three different actions. An SDK that drops the code leaves
     * one sentence for all three; one that invents "unknown" gives a client a
     * branch the engine never reaches.
     */
    @SuppressWarnings("unchecked")
    static void refusalCodeReachesThePublicError(Map<String, Object> v) throws Exception {
        System.out.println("every engine refusal code reaches the public error:");
        List<Object> responses = (List<Object>)
                caseOf(v, "the_engine_refusal_code_reaches_the_public_error").get("responses");
        check(!responses.isEmpty(), "the vectors carry refusal responses");

        String challenge = "{\"challenge_id\":\"c\",\"seed\":1,\"ops\":[],"
                + "\"expires_at\":\"2099-01-01T00:00:00Z\",\"proof_version\":1}";
        for (Object raw : responses) {
            Map<String, Object> response = (Map<String, Object>) raw;
            int status = ((Number) response.get("status")).intValue();
            Map<String, Object> expect = (Map<String, Object>) response.get("expect");
            String wanted = (String) expect.get("reason");

            StringBuilder ignored = new StringBuilder();
            HttpServer s = server(challenge, status, Json.write(response.get("body")), ignored);
            Path dir = Files.createTempDirectory("sawabona-java-conformance-" + status);
            LicenseInvalidException refused = null;
            try {
                clientFor(s, dir, "CONFORMANCE").validate();
            } catch (LicenseInvalidException e) {
                refused = e;
            } catch (Exception other) {
                check(false, "status " + status + ": got " + other.getClass().getSimpleName()
                        + " (" + other.getMessage() + "), want LicenseInvalidException");
                s.stop(0);
                continue;
            } finally {
                s.stop(0);
            }
            if (refused == null) {
                check(false, "status " + status + " did not refuse at all");
                continue;
            }
            String got = refused.reason();
            check(wanted == null ? got == null : wanted.equals(got),
                    "status " + status + ": reason " + got + " (engine said "
                            + response.get("body") + ")");
        }
    }

    /** The challenge the key-binding cases run under: version 1, nothing to draw. */
    static final String BINDING_CHALLENGE_ID = "44444444-4444-4444-4444-444444444444";
    static final String BINDING_CHALLENGE = "{\"challenge_id\":\"" + BINDING_CHALLENGE_ID + "\","
            + "\"seed\":1,\"ops\":[],\"expires_at\":\"2099-01-01T00:00:00Z\",\"proof_version\":1}";

    /**
     * Seal one of the template's claim sets with the vectors' seed, for THIS
     * machine and THIS exchange.
     *
     * <p>The template carries no {@code device_hash} and no
     * {@code challenge_nonce}: both belong to one machine and one exchange, so
     * they cannot live in a shared file. This client compares both, and without
     * them the device or challenge check would refuse first — the key-binding
     * case would then pass for a reason that has nothing to do with the key.
     * {@code null} leaves the claim out, which reproduces the shared envelope.
     */
    @SuppressWarnings("unchecked")
    static Map<String, Object> seal(Map<String, Object> v, String which,
                                    String deviceHash, String challengeNonce) {
        Map<String, Object> template = (Map<String, Object>)
                ((Map<String, Object>) v.get("claims_template")).get(which);
        // Sorted keys, no spaces: the canonical form the vectors were signed in.
        Map<String, Object> claims = new TreeMap<>(template);
        if (deviceHash != null) claims.put("device_hash", deviceHash);
        if (challengeNonce != null) claims.put("challenge_nonce", challengeNonce);
        return new SignedEnvelopes((String) v.get("kid"), (String) v.get("signing_seed_hex"))
                .envelope(claims);
    }

    @SuppressWarnings("unchecked")
    static Map<String, String> pins(Map<String, Object> v) {
        Map<String, String> out = new LinkedHashMap<>();
        ((Map<String, Object>) v.get("trusted_keys")).forEach((k, val) -> out.put(k, (String) val));
        return out;
    }

    /** A pinned client at the vectors' clock: the claims are valid from 1.8e9. */
    static Client pinnedClient(Map<String, Object> v, String serverUrl, Path dir, String licenseKey) {
        Client.Config cfg = new Client.Config();
        cfg.serverUrl = serverUrl;
        cfg.licenseKey = licenseKey;
        cfg.productSlug = "conformance";
        cfg.cacheDir = dir.toString();
        cfg.retryAttempts = 1;
        cfg.timeoutSeconds = 2;
        cfg.allowInsecureHttp = true;   // a loopback test server
        cfg.trustedKeys = pins(v);
        Client c = new Client(cfg);
        long now = ((Number) v.get("now")).longValue();
        c.entitlementClock = () -> now;
        return c;
    }

    /** A cache entry for {@code licenseKey} that WOULD be served offline. */
    static void primeCache(Path dir, String licenseKey, Map<String, Object> envelope, String licenseId) {
        Map<String, Object> inner = new LinkedHashMap<>();
        inner.put("token", "cached");
        inner.put("features", new ArrayList<Object>(List.of("alpha", "beta")));
        inner.put("expires_at", "");
        inner.put("usage_deltas", new LinkedHashMap<String, Object>());
        // Stamped now, or the entry loads as expired and the cache is empty —
        // which would make the refusal below prove nothing about falling back.
        inner.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
        inner.put("license_id", licenseId);
        inner.put("signed_entitlement", envelope);
        new Cache(dir.toString(), licenseKey, SignedEnvelopes.deviceHashFor("conformance"), 72).save(inner);
    }

    /** Field by field: key order is not part of an envelope. */
    @SuppressWarnings("unchecked")
    static boolean sameEnvelope(Object a, Object b) {
        return a instanceof Map && b instanceof Map
                && Json.write(new TreeMap<>((Map<String, Object>) a))
                        .equals(Json.write(new TreeMap<>((Map<String, Object>) b)));
    }

    static Map<String, Object> validateBody(Map<String, Object> envelope) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("valid", true);
        body.put("token", "fresh");
        body.put("features", new ArrayList<Object>(List.of("alpha", "beta")));
        body.put("expires_at", "");
        body.put("signed_entitlement", envelope);
        return body;
    }

    /**
     * The case the whole key binding exists for, and its control.
     *
     * <p>A transplanted envelope carries a genuine signature, this product and
     * this machine. Only the key digest names something the thief does not
     * hold. A cache that WOULD answer is primed first: a refusal that falls
     * through to it serves the very licence the engine's answer was refused for.
     * The accepted case runs through the same path with our own key's claims,
     * so an SDK that refuses every envelope cannot pass.
     */
    @SuppressWarnings("unchecked")
    static void anEntitlementForAnotherKeyIsRefused(Map<String, Object> v) throws Exception {
        System.out.println("an entitlement for another licence key is refused, and the cache is not served:");
        Map<String, Object> refusedCase = caseOf(v, "an_entitlement_for_another_key_is_refused");
        Map<String, Object> acceptedCase = caseOf(v, "an_entitlement_for_our_own_key_is_accepted");
        String key = (String) refusedCase.get("configured_license_key");
        String device = SignedEnvelopes.deviceHashFor("conformance");

        // The seal is the vectors' own: left bare, it reproduces the shared
        // envelopes byte for byte (Ed25519 is deterministic).
        check(sameEnvelope(seal(v, "their_key", null, null), refusedCase.get("envelope")),
                "sealing their_key from the seed reproduces the shared refused envelope");
        check(sameEnvelope(seal(v, "our_key", null, null), acceptedCase.get("envelope")),
                "sealing our_key from the seed reproduces the shared accepted envelope");

        Map<String, Object> theirs = seal(v, "their_key", device, BINDING_CHALLENGE_ID);
        Map<String, Object> ours = seal(v, "our_key", device, BINDING_CHALLENGE_ID);
        String licenseId = (String) ((Map<String, Object>)
                ((Map<String, Object>) v.get("claims_template")).get("our_key")).get("license_id");

        // --- refused: a good cache, and the engine answers with their envelope.
        Path dir = Files.createTempDirectory("sawabona-java-conformance-transplant");
        try {
            primeCache(dir, key, seal(v, "our_key", device, null), licenseId);
            Client.Validation primed = null;
            try {
                primed = pinnedClient(v, "http://127.0.0.1:9", dir, key).validate();
            } catch (Exception e) {
                // reported just below
            }
            check(primed != null && "cache_fallback".equals(primed.source()),
                    "the cache was primed and WOULD be served, so the refusal below proves something");

            StringBuilder ignored = new StringBuilder();
            HttpServer s = server(BINDING_CHALLENGE, 200, Json.write(validateBody(theirs)), ignored);
            Client.Validation served = null;
            Exception refused = null;
            try {
                served = pinnedClient(v, "http://127.0.0.1:" + s.getAddress().getPort(), dir, key).validate();
            } catch (Exception e) {
                refused = e;
            } finally {
                s.stop(0);
            }
            check(served == null, "validate() did not return a licence"
                    + (served == null ? "" : " (it served source=" + served.source() + ")"));
            check(refused instanceof LicenseInvalidException,
                    "the refusal is a LicenseInvalidException (got "
                            + (refused == null ? "none" : refused.getClass().getSimpleName()
                            + ": " + refused.getMessage()) + ")");

            // The refusal must not have written their envelope over ours.
            Map<String, Object> after =
                    new Cache(dir.toString(), key, device, 72).load();
            Object kept = after == null ? null : after.get("signed_entitlement");
            check(kept == null || !sameEnvelope(kept, theirs),
                    "the refusal did not store the transplanted envelope in the cache");
        } finally {
            SawabonaTest.deleteRecursive(dir);
        }

        // --- accepted: the same path, our own key's envelope.
        String ourKey = (String) acceptedCase.get("configured_license_key");
        List<Object> wantFeatures = (List<Object>)
                ((Map<String, Object>) acceptedCase.get("expect")).get("features");
        Path dir2 = Files.createTempDirectory("sawabona-java-conformance-own-key");
        try {
            primeCache(dir2, ourKey, seal(v, "our_key", device, null), licenseId);
            StringBuilder ignored = new StringBuilder();
            HttpServer s = server(BINDING_CHALLENGE, 200, Json.write(validateBody(ours)), ignored);
            Client.Validation got = null;
            Exception failed = null;
            try {
                got = pinnedClient(v, "http://127.0.0.1:" + s.getAddress().getPort(), dir2, ourKey).validate();
            } catch (Exception e) {
                failed = e;
            } finally {
                s.stop(0);
            }
            check(got != null && got.valid() && "online".equals(got.source()),
                    "our own key's envelope is accepted online through the same path"
                            + (failed == null ? "" : " (refused: " + failed.getMessage() + ")"));
            check(got != null && new ArrayList<Object>(got.features()).equals(wantFeatures),
                    "and it grants the signed features " + wantFeatures);
        } finally {
            SawabonaTest.deleteRecursive(dir2);
        }
    }

    public static void main(String[] args) throws Exception {
        System.out.println("sawabona-sdk-java shared conformance vectors:");
        Map<String, Object> v = vectors();
        bindingDigestMatchesTheVectors(v);
        proofVersionReachesTheProof(v);
        refusalCodeReachesThePublicError(v);
        anEntitlementForAnotherKeyIsRefused(v);
        if (failures > 0) {
            System.out.println("FAILED (" + failures + ")");
            System.exit(1);
        }
        System.out.println("all passed");
    }
}
