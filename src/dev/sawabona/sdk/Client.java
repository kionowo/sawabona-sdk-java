package dev.sawabona.sdk;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

/**
 * Java client for the Sawabona licensing platform. Behaviourally identical to
 * the other SDKs; the proof comes from the shared kernel via {@link Proof}.
 */
public final class Client {

    /**
     * The engines Sawabona hosts. A client whose {@link Config#serverUrl} names
     * one of these hosts (exact match, case-insensitive, port ignored) trusts
     * {@link #HOSTED_TRUST_ANCHORS} without the caller pinning anything.
     * Canonical source: {@code sawabona/docs/hosted-trust-anchors.json} in the
     * engine repository.
     */
    public static final Set<String> HOSTED_ENGINE_HOSTS = Set.of("api.sawabona.dev");

    /**
     * The Ed25519 keys the hosted engine signs entitlements with,
     * {@code {kid -> base64 public key}}. Canonical source:
     * {@code sawabona/docs/hosted-trust-anchors.json} in the engine repository,
     * which a parity test checks every SDK against. Compiled in on purpose: a
     * licence's adversary is the machine's own user, who can install a CA and
     * intercept https, so a key fetched at run time anchors nothing. Added to
     * the caller's {@link Config#trustedKeys} for a hosted host only; a
     * self-hosted engine signs with its own key, which its caller pins.
     */
    public static final Map<String,String> HOSTED_TRUST_ANCHORS =
            Map.of("ed25519-catalog-1", "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo=");

    /** Construction options; unset fields take the documented defaults. */
    public static final class Config {
        public String serverUrl;        // required
        public String licenseKey;       // required
        public String productSlug;      // required
        public String cacheDir;         // default $HOME/.sawabona_license_cache
        public int offlineGraceHours = 72;
        public int retryAttempts = 3;
        public int timeoutSeconds = 10;
        /** Pinned {@code {kid -> base64 Ed25519 public key}} trust anchors for
         *  verifying the signed entitlement. Pin current + next for rotation.
         *  For a {@link #serverUrl} whose host is one of
         *  {@link Client#HOSTED_ENGINE_HOSTS}, {@link Client#HOSTED_TRUST_ANCHORS}
         *  are added to these (a key pinned here under the same kid is kept), so
         *  the hosted engine needs none. Any other host is a self-hosted engine:
         *  pin its key, from its {@code GET /api/v1/catalog/public-key}, or
         *  construction fails. Verification is fail-closed on a missing or
         *  unverifiable entitlement (downgrade protection). */
        public Map<String,String> trustedKeys;
        /** Development-only escape hatch (default off), refused at construction
         *  in production ({@link Client#isProductionEnvironment()}). When true:
         *  (1) construction is allowed with NO trust anchor (unsigned /
         *  online-TLS-trust only), and (2) an online answer with no signed
         *  entitlement is accepted on TLS trust instead of being refused. It
         *  never serves an unsigned offline cache. For a local engine that does
         *  not sign. */
        public boolean allowUnsignedFallback = false;
        /** DISTINCT, development-only escape hatch that permits serving an
         *  UNSIGNED (non-Ed25519-verified) offline cache. It is the SOLE way to
         *  serve such a cache and is NEVER implied by {@link #allowUnsignedFallback}
         *  (which governs the ONLINE path only). Refused at construction in
         *  production ({@link Client#isProductionEnvironment()}). Default off. */
        public boolean allowInsecureOfflineCache = false;
        /** Development-only: accept an {@code http://} {@link #serverUrl}. It
         *  reaches loopback addresses ONLY, and construction refuses it in
         *  production ({@link Client#isProductionEnvironment()}), whatever the
         *  URL. Without it an {@code http://} URL is refused — the licence key
         *  travels in the request body, so plain HTTP hands it to anyone on the
         *  path. */
        public boolean allowInsecureHttp = false;
    }

    public record Validation(boolean valid, String status, String token, List<String> features,
                             String source, String plan, String tier, String planName,
                             long deviceCount, long deviceLimit) {
        public boolean hasFeature(String f) { return features != null && features.contains(f); }
    }

    public record Usage(String status, String message, long currentUsage, long usageLimit) {
        public boolean offline() { return "offline".equals(status); }
    }

    /**
     * A buffered usage event the engine refused for good during a replay
     * ({@code reason: "quota_exhausted"}). It has been removed from the offline
     * buffer and will never be sent again. Read them with
     * {@link Client#takeDroppedUsage()}.
     *
     * @param resetsAt RFC 3339 start of the next billing period; null if the engine sent none
     */
    public record DroppedUsage(String eventType, long units, String idempotencyKey,
                               String reason, String resetsAt) {}

    private final Config cfg;
    private final String deviceHash;
    private final HttpClient http;
    /** Buffered events the engine refused for good; {@link #takeDroppedUsage()} hands them over. */
    private final List<DroppedUsage> droppedUsage = new ArrayList<>();
    private final Cache cache;
    private final Entitlement.TrustedKeys trustedKeys;
    private final boolean allowUnsignedFallback;
    private final boolean allowInsecureOfflineCache;
    private final boolean isProduction;
    /** Compared against the envelope's signed {@code license_key_digest}. */
    private final String licenseKeyDigest;
    private volatile List<String> features = List.of();
    /** The bearer token the last accepted validation returned — an online
     *  success or a verified cache fallback. Usage and replay send THIS, not
     *  whatever the token file holds: a validation the engine granted is
     *  authenticated whether or not the cache could be written, and a token
     *  file removed or rewritten underneath does not change what this client
     *  was granted. Cleared with the features on a refusal. */
    private volatile String bearer;
    /**
     * Set when this client refused its licence: a server denial, a cached
     * entitlement it would not serve, or {@link #invalidateCache()}. While set,
     * the offline cache is not read at all — not by {@link #validate()}, not by
     * {@link #checkQuota} — so a file that could not be removed, or one another
     * process wrote after the refusal, cannot bring the licence back. Only a
     * successful online validation clears it.
     */
    private volatile boolean cacheRejected = false;
    /**
     * Set when a validation found neither the server nor a cache this client
     * would serve, and so dropped the features. Usage tracked in that state is
     * kept locally instead of being sent: the cached token is not this client's
     * to use until a validation succeeds again. Cleared by an online success,
     * an accepted cache fallback, and a refusal.
     */
    private volatile boolean awaitingRevalidation = false;
    /** The instant an envelope's {@code nbf}/{@code exp} are read against, in
     *  seconds. Package-private so the shared conformance vectors can pin the
     *  {@code now} their claims were written for; nothing public sets it. */
    java.util.function.LongSupplier entitlementClock = () -> System.currentTimeMillis() / 1000L;

    public Client(Config cfg) {
        if (cfg.serverUrl == null || cfg.serverUrl.isEmpty()
                || cfg.licenseKey == null || cfg.licenseKey.isEmpty()
                || cfg.productSlug == null || cfg.productSlug.isEmpty()) {
            throw new SawabonaException("serverUrl, licenseKey and productSlug are required");
        }
        this.cfg = cfg;
        this.isProduction = isProductionEnvironment();
        // The development opt-ins weaken what the client accepts; none of them
        // is honoured in production, whatever URL it names.
        refuseDevOptInsInProduction(this.isProduction, cfg);
        // Checked BEFORE anything else is derived: the licence key must not be
        // assigned to a client that would send it over a transport that does not
        // protect it.
        cfg.serverUrl = checkServerUrl(cfg.serverUrl, cfg.allowInsecureHttp, this.isProduction);
        this.licenseKeyDigest = Entitlement.licenseKeyDigest(cfg.licenseKey);
        if (cfg.cacheDir == null) cfg.cacheDir = System.getProperty("user.home") + "/.sawabona_license_cache";
        String host;
        try { host = InetAddress.getLocalHost().getHostName(); } catch (Exception e) { host = "unknown"; }
        this.deviceHash = Crypto.sha256Hex((cfg.productSlug + ":" + host).getBytes(StandardCharsets.UTF_8));
        // The insecure mode says "this machine only", and a system proxy quietly
        // undoes that. Java's default selector bypasses loopback through
        // `http.nonProxyHosts` — but that is a DEFAULT somebody can empty, and
        // with it emptied a request to http://127.0.0.1 goes to the proxy
        // (measured, not assumed), so the licence key leaves for whatever host
        // the proxy runs on. The address being local says nothing about the
        // route taken to it, and the SDK must not depend on a bypass list it
        // does not own.
        //
        // Only the insecure path goes direct. An https deployment behind a
        // corporate proxy is a normal thing to be, and TLS is what protects the
        // key there; taking the proxy away would break it for no gain.
        HttpClient.Builder builder =
                HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(cfg.timeoutSeconds));
        if (cfg.serverUrl.toLowerCase().startsWith("http://")) {
            builder = builder.proxy(HttpClient.Builder.NO_PROXY);
        }
        this.http = builder.build();
        this.cache = new Cache(cfg.cacheDir, cfg.licenseKey, deviceHash, cfg.offlineGraceHours);
        // Trust anchors: the caller's pinned keys, plus the embedded hosted-engine
        // keys when the URL names a hosted engine. A key the caller pinned under
        // the same kid is kept.
        this.trustedKeys = Entitlement.TrustedKeys.fromPins(cfg.trustedKeys);
        for (Map.Entry<String,String> anchor : hostedTrustAnchors(cfg.serverUrl).entrySet()) {
            if (this.trustedKeys.get(anchor.getKey()) == null) {
                this.trustedKeys.withKey(anchor.getKey(), anchor.getValue());
            }
        }
        this.allowUnsignedFallback = cfg.allowUnsignedFallback;
        this.allowInsecureOfflineCache = cfg.allowInsecureOfflineCache;

        // Strict by default, everywhere — not only in production. This client is
        // ALWAYS cache-capable, and with no trust anchor it could verify neither
        // an answer nor a cached entitlement (the cache's HMAC seal is locally
        // forgeable). Refuse to build it rather than run on TLS trust, unless
        // the caller opted into that for development.
        if (this.trustedKeys.isEmpty() && !this.allowUnsignedFallback) {
            throw new SawabonaException("Client has no trust anchor for " + cfg.serverUrl
                    + ": the keys built into this SDK cover the hosted engine ("
                    + String.join(", ", new TreeSet<>(HOSTED_ENGINE_HOSTS))
                    + ") only, and a self-hosted engine signs with its own key. Pin it with "
                    + "Config.trustedKeys = Map.of(kid, publicKeyB64), from the engine's "
                    + "GET /api/v1/catalog/public-key. For development only, "
                    + "Config.allowUnsignedFallback = true runs without one (refused in production).");
        }
    }

    /**
     * {@link #HOSTED_TRUST_ANCHORS} when {@code serverUrl} names a hosted engine
     * (its host is one of {@link #HOSTED_ENGINE_HOSTS}: exact match,
     * case-insensitive, port ignored), else none.
     */
    static Map<String,String> hostedTrustAnchors(String serverUrl) {
        String host;
        try {
            host = new URI(serverUrl).getHost();
        } catch (URISyntaxException e) {
            return Map.of();
        }
        if (host == null) return Map.of();
        return HOSTED_ENGINE_HOSTS.contains(host.toLowerCase(Locale.ROOT)) ? HOSTED_TRUST_ANCHORS : Map.of();
    }

    /** Refuse, in production, every development opt-in that is turned on. */
    private static void refuseDevOptInsInProduction(boolean production, Config cfg) {
        if (!production) return;
        List<String> named = new ArrayList<>();
        if (cfg.allowUnsignedFallback) named.add("Config.allowUnsignedFallback");
        if (cfg.allowInsecureOfflineCache) named.add("Config.allowInsecureOfflineCache");
        if (cfg.allowInsecureHttp) named.add("Config.allowInsecureHttp");
        if (named.isEmpty()) return;
        throw new SawabonaException(String.join(", ", named)
                + (named.size() == 1 ? " is a development-only option and is" : " are development-only options and are")
                + " refused when SAWABONA_ENVIRONMENT is production, prod or staging");
    }

    /** Whether a hosted or pinned key is trusted under {@code kid}. For the tests. */
    boolean trusts(String kid) {
        return trustedKeys.get(kid) != null;
    }

    /**
     * Refuse a server URL the licence key must not be sent to.
     *
     * <p>The key travels in the body of every challenge and validate, so the
     * transport is what keeps it secret — and {@code http://} keeps nothing. It
     * was accepted silently, which also meant a client could be pointed at a
     * plain HTTP proxy and never notice it had stopped verifying anything.
     *
     * <p>{@code https://} is the only scheme accepted. {@code allowInsecureHttp}
     * is a development-only opt-in, it reaches loopback addresses only, and it
     * is refused in production ({@link #isProductionEnvironment()}).
     *
     * @return the URL with any trailing slashes removed
     */
    static String checkServerUrl(String serverUrl, boolean allowInsecureHttp, boolean production) {
        String url = serverUrl == null ? "" : serverUrl.trim();
        while (url.endsWith("/")) url = url.substring(0, url.length() - 1);
        if (url.isEmpty()) throw new SawabonaException("serverUrl is required");
        URI parsed;
        try {
            parsed = new URI(url);
        } catch (URISyntaxException e) {
            throw new SawabonaException(
                    "serverUrl must be an absolute URL with a scheme and a host, got " + serverUrl);
        }
        String scheme = parsed.getScheme() == null ? "" : parsed.getScheme().toLowerCase();
        String host = parsed.getHost();
        if (scheme.isEmpty() || host == null || host.isEmpty()) {
            throw new SawabonaException(
                    "serverUrl must be an absolute URL with a scheme and a host, got " + serverUrl);
        }
        // `a@b` is host `b` with user `a`, which is the opposite of how it
        // reads — and credentials in a URL reach logs, proxies and Referer
        // headers besides. Nothing here needs them: the licence key is the
        // credential and it travels in the body.
        if (parsed.getUserInfo() != null || parsed.getRawUserInfo() != null) {
            throw new SawabonaException("serverUrl must not carry user information, and "
                    + serverUrl + " does. The part before '@' is the host to a reader and "
                    + "credentials to a parser, so a URL written that way reaches a different "
                    + "engine than it appears to.");
        }
        if (scheme.equals("https")) return url;
        if (!scheme.equals("http")) {
            throw new SawabonaException("serverUrl scheme must be https, got " + scheme
                    + " — the licence key travels in the request body and only TLS keeps it secret");
        }
        if (!allowInsecureHttp) {
            throw new SawabonaException("serverUrl must use https, got " + url
                    + ". The licence key travels in the request body, so plain HTTP hands it to "
                    + "anyone on the path. For a local engine during development set "
                    + "Config.allowInsecureHttp = true");
        }
        if (production) {
            throw new SawabonaException("Config.allowInsecureHttp is a development-only option and "
                    + "is refused when SAWABONA_ENVIRONMENT is production, prod or staging");
        }
        if (!isLoopbackHost(host)) {
            throw new SawabonaException("Config.allowInsecureHttp reaches loopback addresses only, "
                    + "not " + host + " — anywhere else the licence key crosses a network in the "
                    + "clear. A name other than `localhost` is refused whatever it resolves to: "
                    + "the policy must not depend on an answer somebody else controls.");
        }
        return url;
    }

    /**
     * True for the machine itself: the literal name {@code localhost}, the
     * whole 127/8 block, and {@code ::1}.
     *
     * <p><b>Nothing is resolved.</b> This used to call
     * {@code InetAddress.getByName(host).isLoopbackAddress()}, which asks a
     * resolver — so any name whose zone answers 127.0.0.1 passed, and the owner
     * of that zone is whoever registered it. Worse, the answer can change
     * between this check and the connection: the name is looked up again when
     * the request is made, and the second answer need not be the first. A
     * policy decided by somebody else's DNS is not a policy.
     *
     * <p>So a NAME is loopback only when it IS {@code localhost}, and an
     * address is parsed syntactically — never looked up.
     *
     * <p>Public so that {@link dev.sawabona.sdk.billing.BillingClient}, in its
     * own package, applies this rule rather than a second copy of it that could
     * drift.
     */
    public static boolean isLoopbackHost(String host) {
        String h = host.trim().toLowerCase();
        if (h.startsWith("[") && h.endsWith("]")) h = h.substring(1, h.length() - 1);
        if (h.equals("localhost")) return true;

        byte[] literal = parseIpLiteral(h);
        if (literal == null) return false;   // a name that is not "localhost"
        try {
            return InetAddress.getByAddress(literal).isLoopbackAddress();
        } catch (UnknownHostException e) {
            return false;
        }
    }

    /**
     * The bytes of an IPv4 or IPv6 literal, or null when this is not one.
     *
     * <p>Written out rather than handed to {@code InetAddress.getByName}: that
     * method resolves anything that is not a literal, which is the behaviour
     * this exists to avoid. Only the dotted-quad and the forms
     * {@code Inet6Address.getByName} accepts for a literal are recognised, and
     * a literal never touches the network.
     */
    private static byte[] parseIpLiteral(String h) {
        String[] quad = h.split("\\.", -1);
        if (quad.length == 4) {
            byte[] out = new byte[4];
            for (int i = 0; i < 4; i++) {
                if (quad[i].isEmpty() || quad[i].length() > 3) return null;
                for (int c = 0; c < quad[i].length(); c++) {
                    if (quad[i].charAt(c) < '0' || quad[i].charAt(c) > '9') return null;
                }
                int v = Integer.parseInt(quad[i]);
                if (v > 255) return null;
                out[i] = (byte) v;
            }
            return out;
        }
        // IPv6: only hex digits, colons and an embedded IPv4 tail. Anything
        // else — a letter that is not a hex digit, a '%zone' — is not a literal
        // this accepts, so it is a name and gets no lookup.
        if (h.indexOf(':') < 0) return null;
        for (int i = 0; i < h.length(); i++) {
            char c = h.charAt(i);
            boolean ok = c == ':' || c == '.'
                    || (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f');
            if (!ok) return null;
        }
        try {
            // Safe: every character above is one a literal may contain, so this
            // cannot become a DNS query.
            return InetAddress.getByName(h).getAddress();
        } catch (UnknownHostException e) {
            return null;
        }
    }

    /**
     * Whether this is a production deployment: {@code SAWABONA_ENVIRONMENT},
     * trimmed and lower-cased, is {@code production}, {@code prod} or
     * {@code staging}. Unset, empty or blank is not production.
     *
     * <p>It is the only variable read. {@code ENVIRONMENT} and {@code NODE_ENV}
     * belong to the host application, which sets them for its own reasons, and
     * must not change what the SDK accepts. In production every development
     * opt-in ({@link Config#allowUnsignedFallback},
     * {@link Config#allowInsecureOfflineCache}, {@link Config#allowInsecureHttp},
     * and the billing client's loopback http) is refused at construction.
     * Public so that {@link dev.sawabona.sdk.billing.BillingClient}, in its own
     * package, asks the same question rather than keeping a second reading that
     * could drift.
     */
    public static boolean isProductionEnvironment() {
        return isProductionValue(System.getenv("SAWABONA_ENVIRONMENT"));
    }

    /** The reading of one {@code SAWABONA_ENVIRONMENT} value; null is unset. */
    static boolean isProductionValue(String env) {
        if (env == null) return false;
        switch (env.trim().toLowerCase(Locale.ROOT)) {
            case "production":
            case "prod":
            case "staging":
                return true;
            default:
                return false;
        }
    }

    /**
     * Verify a signed-entitlement envelope against the pinned keys.
     *
     * <ul>
     *   <li><b>No trust anchor</b> → {@code null}: only reachable with the
     *       development opt-in {@code allowUnsignedFallback} (construction
     *       refuses it otherwise), so the caller falls back to TLS-trust.</li>
     *   <li><b>Anchor, envelope present</b> → verify; bad sig / unknown kid /
     *       expired / device mismatch throws {@link LicenseInvalidException}.</li>
     *   <li><b>Anchor, envelope absent</b> → throws by default: refusing to
     *       silently downgrade to unsigned is the point of an anchor. Only
     *       {@code allowUnsignedFallback} turns this back into {@code null}.</li>
     * </ul>
     * Runs both online and on cache load.
     */
    private static void requireClaim(String name, String value) {
        if (value == null || value.isEmpty()) {
            throw new LicenseInvalidException("entitlement carries no " + name
                    + " — refusing an entitlement whose identity cannot be checked");
        }
    }

    /**
     * A valid signature says "the engine wrote this", never "the engine wrote
     * this for me". Compare every identity the engine signed against the
     * validation actually being performed; a claim that cannot be compared is a
     * refusal, because an entitlement signed without one would otherwise work
     * everywhere at once.
     *
     * @param challengeNonce the challenge id THIS client just sent (online), or
     *                       null on the cache path where no exchange is running
     * @param expectLicenseId the licence the cache entry was written for, or null
     */
    private void assertEntitlementIsOurs(Entitlement.Claims c, String challengeNonce,
                                         String expectLicenseId, boolean requireKeyBinding) {
        requireClaim("license_id", c.licenseId());
        requireClaim("tenant_id", c.tenantId());
        requireClaim("product_slug", c.productSlug());
        requireClaim("jti", c.jti());

        if (!c.productSlug().equals(cfg.productSlug)) {
            throw new LicenseInvalidException("entitlement is for another product ("
                    + c.productSlug() + ", not " + cfg.productSlug + ")");
        }
        if (c.deviceHash() == null || c.deviceHash().isEmpty()) {
            throw new LicenseInvalidException("entitlement is not bound to a device");
        }
        if (!c.deviceHash().equals(deviceHash)) {
            throw new LicenseInvalidException("entitlement is bound to a different device");
        }
        if (challengeNonce != null && !challengeNonce.isEmpty()) {
            // Anti-replay: the engine signs the challenge it consumed, so an
            // entitlement from an earlier exchange cannot answer this one.
            if (c.challengeNonce() == null || c.challengeNonce().isEmpty()) {
                throw new LicenseInvalidException("entitlement is not bound to a challenge");
            }
            if (!c.challengeNonce().equals(challengeNonce)) {
                throw new LicenseInvalidException("entitlement answers a different challenge");
            }
        }
        // Anti-transplant: the entitlement names the licence KEY it was issued
        // for, and the comparison is made every time the claim is there — online
        // and offline alike. Everything above compares the envelope against
        // something the holder can also copy; this compares it against the key
        // THIS client is configured with, which a transplanted envelope cannot
        // name.
        if (c.licenseKeyDigest() != null && !c.licenseKeyDigest().isEmpty()) {
            if (!c.licenseKeyDigest().equals(licenseKeyDigest)) {
                throw new LicenseInvalidException("entitlement was issued for another licence key");
            }
        } else if (requireKeyBinding) {
            // Refused OFFLINE, where the only other anchor is the cache document
            // — written locally, and transplantable whole. Online the engine
            // answered the key we just sent it, so an envelope from an engine
            // that does not sign the field yet is still tolerated there.
            throw new LicenseInvalidException("cached entitlement carries no licence-key binding "
                    + "— refusing an offline envelope that cannot be tied to the configured key");
        }
        // Kept as defence in depth, never as the sole identity: this value comes
        // out of the cache document beside the envelope, and that document is
        // written locally.
        if (expectLicenseId != null && !expectLicenseId.isEmpty()
                && !c.licenseId().equals(expectLicenseId)) {
            throw new LicenseInvalidException("cached entitlement belongs to another licence");
        }
    }

    Entitlement.Claims verifySigned(Object envelope, String challengeNonce,
                                            String expectLicenseId, boolean requireKeyBinding) {
        if (trustedKeys.isEmpty()) {
            return null; // no trust anchor -> TLS-trust
        }
        if (envelope != null) {
            Entitlement.Claims claims = Entitlement.verify(envelope, trustedKeys, entitlementClock.getAsLong());
            assertEntitlementIsOurs(claims, challengeNonce, expectLicenseId, requireKeyBinding);
            return claims;
        }
        // A trust anchor but no signed entitlement — a downgrade attempt or an
        // engine that does not sign. Fail closed unless the development opt-in
        // is set.
        if (allowUnsignedFallback) {
            return null;
        }
        throw new LicenseInvalidException("server returned no signed entitlement but this client has a "
                + "trust anchor — refusing to downgrade to unsigned (Config.allowUnsignedFallback "
                + "accepts one, in development only)");
    }

    /**
     * The challenge's {@code proof_version}, or a refusal this client can act on.
     *
     * <p>Absent reads as 1 (backward compatible). A version this build cannot
     * compute, and a value that is not a whole number at all, both raise a plain
     * {@link SawabonaException}: NOT a {@link LicenseInvalidException}. That
     * distinction is the whole point — an upgrade-required condition says
     * nothing about the licence, so it must not invalidate the cache or be
     * reported to the customer as a denial.
     */
    private static int readProofVersion(Object advertised) {
        if (advertised == null) return Proof.Versions.CURRENT;
        if (!(advertised instanceof Number n) || n.doubleValue() != Math.floor(n.doubleValue())) {
            throw new SawabonaException(
                    "challenge advertised a malformed proof_version (" + advertised + ")");
        }
        int version = n.intValue();
        if (!Proof.Versions.supports(version)) {
            throw new UpgradeRequiredException("server requires proof_version " + version
                    + " but this client only supports " + Proof.Versions.CURRENT
                    + "; upgrade the Sawabona SDK", version, Proof.Versions.CURRENT);
        }
        return version;
    }

    private static final class Resp { int status; String body; }

    private Resp post(String url, String json, String bearer) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(cfg.timeoutSeconds))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8));
        if (bearer != null) b.header("Authorization", "Bearer " + bearer);
        HttpResponse<String> r = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        Resp out = new Resp();
        out.status = r.statusCode();
        out.body = r.body();
        return out;
    }

    /**
     * Refuse an unsigned cached token whose own clock says it is not usable.
     *
     * The signed path verifies nbf/exp inside the envelope. The dev-only
     * unsigned path had nothing: a token expired weeks ago, or a payload that
     * is not JSON at all, was served as a valid licence. Fail closed — a
     * missing or non-numeric `exp` is a refusal, not a licence without end.
     *
     * On refusal the licence is dropped and the cache marked refused, so no
     * later call reads it again before an online validation succeeds.
     */
    private void assertJwtIsTemporallyValid(String token) {
        long now = System.currentTimeMillis() / 1000L;
        Map<String,Object> claims;
        try {
            claims = jwtClaims(token);
        } catch (RuntimeException ex) {
            throw revoked(new LicenseInvalidException(
                    "cached token payload could not be decoded: " + ex.getMessage()));
        }
        Object rawExp = claims.get("exp");
        if (!(rawExp instanceof Number)) {
            throw revoked(new LicenseInvalidException(
                    "cached token carries no numeric exp; refusing to treat it as unexpiring"));
        }
        long exp = ((Number) rawExp).longValue();
        if (exp <= now) {
            throw revoked(new LicenseInvalidException("cached token expired at " + exp));
        }
        Object rawNbf = claims.get("nbf");
        if (rawNbf != null) {
            if (!(rawNbf instanceof Number)) {
                throw revoked(new LicenseInvalidException("cached token carries a non-numeric nbf"));
            }
            if (((Number) rawNbf).longValue() > now) {
                throw revoked(new LicenseInvalidException("cached token is not valid yet"));
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String,Object> jwtClaims(String token) {
        String[] parts = token.split("\\.");
        if (parts.length != 3) throw new SawabonaException("malformed JWT");
        // Tolerate padded base64url payloads: the strict url decoder rejects '=',
        // which would surface a padded JWT as a transport error and trigger pointless
        // retries. Normalize padding before decoding (matches the C#/Go SDKs).
        String seg = parts[1];
        int pad = (4 - seg.length() % 4) % 4;
        if (pad > 0) seg = seg + "=".repeat(pad);
        byte[] raw = Base64.getUrlDecoder().decode(seg);
        Object o = Json.parse(new String(raw, StandardCharsets.UTF_8));
        return (o instanceof Map) ? (Map<String,Object>) o : Map.of();
    }

    @SuppressWarnings("unchecked")
    private Validation validateOnline() {
        try {
            // 1. challenge
            Map<String,Object> chReq = new LinkedHashMap<>();
            chReq.put("license_key", cfg.licenseKey);
            chReq.put("product_slug", cfg.productSlug);
            chReq.put("device_hash", deviceHash);
            Resp r = post(cfg.serverUrl + "/api/v1/geometric-proof/challenge", Json.write(chReq), null);
            // The challenge answers the same authoritative denials as validate: an
            // unknown, revoked or wrong-product licence is refused HERE, before any
            // proof. Treating it as an outage meant retrying and then serving the
            // cached entitlement of a licence the engine had just refused.
            if (r.status == 400 || r.status == 401 || r.status == 403 || r.status == 404)
                throw refusal("challenge denied: HTTP " + r.status + ": " + r.body, r.status, r.body);
            if (r.status < 200 || r.status >= 300) throw new SawabonaException("challenge request failed: " + r.status);
            Object chObj = Json.parse(r.body);
            if (!(chObj instanceof Map)) throw new SawabonaException("invalid challenge JSON");
            Map<String,Object> ch = (Map<String,Object>) chObj;
            String challengeId = (String) ch.get("challenge_id");
            Object ops = ch.get("ops");
            if (challengeId == null || ops == null) throw new SawabonaException("challenge missing required fields");
            long seed = Cache.asLong(ch.get("seed"), 0);
            // No target_set: the challenge does not announce the figure family.
            // Reading it here defaulted to "greek" — one of three
            // families, so two proofs in three were computed against the wrong one.
            boolean requireGpv = Boolean.TRUE.equals(ch.get("require_gpv"));
            // The version the engine says the exchange runs at. Absent means 1 —
            // the only version that has ever shipped, and what every engine
            // predating the field speaks. The value was IGNORED and the kernel
            // always asked for 1, so the day the engine advertises 2 this client
            // would answer in 1, receive HTTP 400/403, and report that as an
            // authoritative denial: a protocol upgrade read to the customer as a
            // revoked licence, and the cache invalidated with it.
            int proofVersion = readProofVersion(ch.get("proof_version"));

            // 2. proof via the kernel
            Proof.Result pr = Proof.compute(cfg.licenseKey, deviceHash, challengeId, seed,
                    Json.write(ops), proofVersion, requireGpv);

            // 3. submit
            Map<String,Object> proofObj = new LinkedHashMap<>();
            proofObj.put("challenge_id", challengeId);
            proofObj.put("proof", pr.proof());
            if (pr.gpv() != null) proofObj.put("gpv_proof", pr.gpv());
            Map<String,Object> sub = new LinkedHashMap<>();
            sub.put("license_key", cfg.licenseKey);
            sub.put("product_slug", cfg.productSlug);
            sub.put("client_id", deviceHash);
            // The server binds the challenge to the device_hash sent at
            // challenge time and rejects a validate that does not carry the
            // matching fingerprint (anti-replay across devices).
            sub.put("device_fingerprint", deviceHash);
            sub.put("proof", proofObj);
            Resp vr = post(cfg.serverUrl + "/api/v1/licenses/validate", Json.write(sub), null);
            // 404 included: an unknown licence answers 404 on validate — the engine's own e2e suite asserts it. Classifying it as retryable meant the SDK retried, gave up, and then SERVED THE CACHE: a licence deleted at the engine kept working for the whole offline grace period. The challenge stage now classifies the same four statuses.
            if (vr.status == 400 || vr.status == 401 || vr.status == 403 || vr.status == 404)
                throw refusal("HTTP " + vr.status + ": " + vr.body, vr.status, vr.body);
            if (vr.status < 200 || vr.status >= 300)
                throw new SawabonaException("server returned status " + vr.status);
            Object vo = Json.parse(vr.body);
            if (!(vo instanceof Map)) throw new SawabonaException("invalid validation JSON");
            Map<String,Object> v = (Map<String,Object>) vo;
            String token = (String) v.get("token");
            if (token == null) throw new SawabonaException("validation response missing token");

            // Authoritative claims: prefer the Ed25519-signed entitlement (the
            // only artifact this client can cryptographically verify, against a
            // pinned public key). It supersedes the HS256 JWT and the unsigned
            // body. Fall back to JWT-decoded claims only under the development
            // opt-in allowUnsignedFallback (no anchor, or an engine not signing).
            Object envelope = v.get("signed_entitlement");
            Entitlement.Claims signed = verifySigned(envelope, challengeId, null, false);

            List<String> feats;
            String plan, tier, planName;
            if (signed != null) {
                feats = signed.features();
                plan = signed.plan();
                tier = signed.tier();
                planName = signed.planName();
            } else {
                Map<String,Object> claims = jwtClaims(token);
                feats = Cache.asStrList(claims.get("features"));
                plan = (String) claims.get("plan");
                tier = (String) claims.get("tier");
                planName = (String) claims.get("plan_name");
            }

            this.features = feats;
            this.bearer = token;
            // The server has just answered yes: a cache refused earlier is
            // usable again.
            this.cacheRejected = false;
            this.awaitingRevalidation = false;
            saveCache(token, feats, plan, tier, planName, v, envelope,
                    signed != null ? signed.licenseId() : null);

            return new Validation(true, "success", token, feats, "online", plan, tier, planName,
                    Cache.asLong(v.get("device_count"), -1), Cache.asLong(v.get("device_limit"), -1));
        } catch (SawabonaException e) {
            throw e;
        } catch (Exception e) {
            throw new SawabonaException("transport error: " + e.getMessage());
        }
    }

    private void saveCache(String token, List<String> feats, String plan, String tier,
                           String planName,
                           Map<String,Object> v, Object signedEntitlement, String licenseId) {
        Map<String,Object> inner = new LinkedHashMap<>();
        inner.put("token", token);
        inner.put("features", new ArrayList<Object>(feats));
        inner.put("expires_at", v.getOrDefault("expires_at", ""));
        if (v.get("permit") instanceof String s) inner.put("permit", s);
        if (v.get("quota") instanceof Number n) inner.put("quota", n.longValue());
        if (plan != null) inner.put("plan", plan);
        if (tier != null) inner.put("tier", tier);
        if (planName != null) inner.put("plan_name", planName);
        inner.put("usage_deltas", new LinkedHashMap<String,Object>());
        inner.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
        // Persist the signed envelope so it can be re-verified on cache load.
        // It round-trips as a plain JSON object.
        if (signedEntitlement != null) inner.put("signed_entitlement", signedEntitlement);
        // The licence this entry was written for. Without it, an envelope lifted
        // from another licence's cache file verifies perfectly and is served.
        if (licenseId != null) inner.put("license_id", licenseId);
        cache.save(inner);
    }

    /**
     * Online-first validation with retry + cache fallback.
     *
     * A refusal (HTTP 400/401/403/404, or a cached entitlement this client will not
     * serve) drops the licence from memory before the cache is deleted, and the
     * cache is not used again until an online validation succeeds. If the cache
     * files cannot be removed, the refusal is still what is thrown; the failure
     * is on {@link SawabonaException#cacheCleanupError()}.
     *
     * When neither the server nor a usable cache answers, the features are
     * dropped too ({@link #hasFeature} answers false) and {@link #trackUsage}
     * keeps events locally, without sending them, until a validation succeeds.
     */
    public Validation validate() {
        for (int attempt = 1; attempt <= cfg.retryAttempts; attempt++) {
            try {
                return validateOnline();
            } catch (LicenseInvalidException e) {
                // The denial is what is thrown, whatever the disk does.
                throw revoked(e);
            } catch (UpgradeRequiredException e) {
                // Permanent, and not a licence refusal: retrying cannot make
                // this build newer, and serving the cache would hide the only
                // action an operator can take. The cache is left alone — the
                // licence is not what is wrong.
                throw e;
            } catch (SawabonaException e) {
                if (attempt < cfg.retryAttempts) {
                    double s = Math.min(0.1 * Math.pow(2, attempt - 1), 30);
                    try { Thread.sleep((long) (s * 1000)); } catch (InterruptedException ignore) { Thread.currentThread().interrupt(); }
                    continue;
                }
                // Carry WHAT went wrong, the way the Python and Go SDKs do. It
                // used to be replaced by the attempt count alone, so a client
                // that is merely too old for the protocol — the one failure a
                // customer can act on — reported nothing but "failed after 3
                // attempts" and the instruction to upgrade was thrown away.
                // Built first so a cache refused below can attach its cleanup
                // failure to it.
                SawabonaException refusal = new SawabonaException("license validation failed after "
                        + cfg.retryAttempts + " attempts: " + e.getMessage());
                Validation cv = validateFromCache(refusal);
                if (cv != null) return cv;
                // Neither the server nor a cache this client accepts said yes:
                // what a previous success granted must stop answering
                // hasFeature with yes. Not a refusal — the cache files and the
                // buffered usage stay for the next replay.
                features = List.of();
                awaitingRevalidation = true;
                throw refusal;
            }
        }
        throw new SawabonaException("license validation failed");
    }

    private Validation validateFromCache(SawabonaException refusal) {
        // A cache this client already refused stays refused until the server
        // says otherwise: the fallback is not even read.
        if (cacheRejected) return null;
        Map<String,Object> e = cache.load();
        if (e == null) return null;
        String token = (String) e.get("token");
        if (token == null) return null;
        List<String> feats = Cache.asStrList(e.get("features"));
        String plan = (String) e.get("plan");
        String tier = (String) e.get("tier");
        String planName = (String) e.get("plan_name");

        Object envelope = e.get("signed_entitlement");
        if (envelope != null && !trustedKeys.isEmpty()) {
            // Cryptographically RE-VERIFY the cached envelope on load. A forged
            // cache entry no longer carries a valid server signature — this is
            // what closes the forgeable-cache-seal gap. Also enforces nbf/exp.
            try {
                Entitlement.Claims claims =
                        verifySigned(envelope, null, (String) e.get("license_id"), true);  // never null here
                feats = claims.features();
                plan = claims.plan();
                tier = claims.tier();
                planName = claims.planName();
            } catch (LicenseInvalidException ex) {
                revoked(refusal);
                return null;
            }
        } else if (!(allowInsecureOfflineCache && !isProduction)) {
            // No verifiable signed entitlement in the cached entry. Refuse the
            // offline fallback and invalidate. This covers every case that must
            // never be served offline: a pinned-but-unsigned entry, no trust
            // anchor at all, and the online-TLS-only rollout — note that
            // allowUnsignedFallback is an ONLINE flag that deliberately does NOT
            // authorize serving the offline cache here. Serving an unsigned
            // offline cache is possible ONLY via the distinct, non-production
            // allowInsecureOfflineCache dev flag handled by the else branch.
            revoked(refusal);
            return null;
        }
        // else: DEV-ONLY insecure offline cache (never in production). Nothing has
        // verified this token, so its own temporal claims are the only thing left
        // that can refuse it — and they were never read. An expired JWT, or one
        // whose payload is not decodable at all, was served as a valid licence.
        else {
            assertJwtIsTemporallyValid(token);
        }

        // Mirror the online path: populate the client's held feature state so
        // hasFeature works in the offline cache-fallback scenario the cache exists for.
        this.features = feats;
        this.bearer = token;
        // A token is usable again: usage goes back to the server. A refusal is
        // not lifted here — only the server may do that.
        this.awaitingRevalidation = false;
        return new Validation(true, "cache_fallback", token, feats, "cache_fallback",
                plan, tier, planName, -1, -1);
    }

    /**
     * Flush usage buffered while offline to the keyless endpoint.
     *
     * Claim, send, acknowledge — never take-and-clear. The spool is emptied only
     * for a bucket the server has taken; until then it sits in the in-flight
     * section ON DISK, so a crash mid-replay loses nothing and the re-send
     * dedupes on the key it already carried.
     *
     * Reads-and-claims the buffer atomically; on any
     * per-item failure (transport or non-2xx) the not-yet-sent delta is
     * re-buffered via {@link Cache#bumpDelta} so nothing is silently lost — a
     * throttle ({@code 429} with no reason) included. The one exception is
     * {@code 429} with {@code reason: "quota_exhausted"}: the period's allowance
     * cannot hold the event, so it can never be counted where it belongs. The
     * bucket is retired — removed from the spool and recorded for
     * {@link #takeDroppedUsage()} — instead of being replayed forever, filling
     * the buffer and, after the reset, being charged to a period it was never
     * part of.
     * Best-effort — never throws. Mirrors Python _replay_offline_usage / Go
     * replayOfflineUsage.
     */
    private void replayOfflineUsage(String bearer) {
        Map<String,List<Cache.BufferedDelta>> deltas = cache.claimUsageDeltas();
        for (Map.Entry<String,List<Cache.BufferedDelta>> en : deltas.entrySet()) {
            String evt = en.getKey();
            // One POST per bucket, each under its own key: units buffered under
            // different keys are never summed into one request.
            for (Cache.BufferedDelta bucket : en.getValue()) {
                long qty = bucket.quantity();
                String idemKey = bucket.idempotencyKey();
                Map<String,Object> body = new LinkedHashMap<>();
                body.put("units", qty);
                body.put("event_type", evt);
                // Stable per-bucket key: if the server already committed this delta on
                // an earlier attempt but the response was lost, this retry dedups
                // (UNIQUE(license_id, idempotency_key)) instead of re-billing.
                body.put("idempotency_key", idemKey);
                boolean ok = false;
                try {
                    // Keyless: the licence is derived from the Bearer JWT — the
                    // plaintext key never goes in the URL.
                    Resp r = post(cfg.serverUrl + "/api/v1/licenses/usage", Json.write(body), bearer);
                    ok = r.status >= 200 && r.status < 300;
                    String[] quota = quotaRefusal(r);
                    if (quota != null) {
                        cache.acknowledgeDelta(evt, idemKey);
                        synchronized (droppedUsage) {
                            droppedUsage.add(new DroppedUsage(evt, qty, idemKey, quota[0], quota[1]));
                        }
                        continue;
                    }
                } catch (Exception ignore) {
                    ok = false; // server unreachable again
                }
                if (!ok) {
                    // Released back to the buffer under the SAME key, so the next
                    // replay stays idempotent: a dropped response after a server
                    // commit must not double-bill.
                    cache.releaseDelta(evt, qty, idemKey);
                    continue;
                }
                // Acknowledged, and only now removed. Everything between the
                // claim and this line is recoverable: the bucket is on disk, in
                // flight, under the key the server deduped on.
                cache.acknowledgeDelta(evt, idemKey);
            }
        }
    }

    /**
     * The engine's quota refusal read off a usage response, as
     * {@code {reason, resetsAt}} ({@code resetsAt} may be null); null for
     * anything else — notably a {@code 429} without a reason, which is the
     * request throttle and is retried.
     */
    private static String[] quotaRefusal(Resp r) {
        if (r.status != 429) return null;
        Object parsed;
        try { parsed = Json.parse(r.body); } catch (RuntimeException e) { return null; }
        if (!(parsed instanceof Map<?,?> m)) return null;
        if (!"quota_exhausted".equals(m.get("reason"))) return null;
        return new String[] {"quota_exhausted", m.get("resets_at") instanceof String t ? t : null};
    }

    /**
     * Return, and forget, the buffered usage events the engine refused for good
     * ({@code reason: "quota_exhausted"}) during a replay. They are already out
     * of the offline buffer and will never be sent again. Each is returned once.
     */
    public List<DroppedUsage> takeDroppedUsage() {
        synchronized (droppedUsage) {
            List<DroppedUsage> out = List.copyOf(droppedUsage);
            droppedUsage.clear();
            return out;
        }
    }

    /**
     * Track a usage event; transport failure → recorded locally, status "offline".
     * Throws {@link UsageQuotaExhaustedException} when the period's allowance is
     * used up; that event is not buffered.
     */
    public Usage trackUsage(String eventType, long quantity, Map<String,String> metadata) {
        // Keyless usage endpoint: the licence is derived from the Bearer JWT
        // (validate-issued token) — the plaintext key never goes in the URL.
        // The keyless contract is exactly {units, event_type}; ``metadata`` is
        // kept in the public signature for compatibility but is not sent.
        Map<String,Object> body = new LinkedHashMap<>();
        body.put("units", quantity);
        body.put("event_type", eventType);
        // Fresh idempotency key for the live event. If the server commits it but
        // the response is lost (transport error below), the delta is re-buffered
        // under this SAME key, so its later replay dedups instead of double-billing.
        // Distinct live events get distinct keys and each increments once.
        String liveKey = UUID.randomUUID().toString();
        body.put("idempotency_key", liveKey);
        if (awaitingRevalidation) {
            // The last validation found neither server nor usable cache: the
            // cached token is not this client's to send. Keep the event for the
            // replay after the next successful validation.
            if (!cache.rebufferDelta(eventType, quantity, liveKey)) {
                throw new SawabonaException(
                        "Usage could not be tracked: the licence awaits revalidation AND the "
                        + "event could not be recorded locally, so it is lost unless you "
                        + "retry it.");
            }
            return new Usage("offline", "Usage tracked locally", -1, -1);
        }
        // The token the last accepted validation returned, held in memory. It
        // used to be re-read from the token file on every call, so a
        // validation the engine had just granted sent its usage
        // unauthenticated whenever the cache could not be written, and a
        // token file removed underneath did the same. The file is read only by
        // a client that has not validated yet in this process, and never by
        // one that refused its cache.
        String bearer = this.bearer;
        if (bearer == null && !cacheRejected) {
            Map<String,Object> entry = cache.load();
            if (entry != null && entry.get("token") instanceof String t) bearer = t;
        }
        // Replay-and-clear buffered offline usage BEFORE the live event, so the
        // server does not permanently undercount and the local buffer does not
        // grow without bound.
        replayOfflineUsage(bearer);
        try {
            Resp r = post(cfg.serverUrl + "/api/v1/licenses/usage", Json.write(body), bearer);
            String[] quota = quotaRefusal(r);
            if (quota != null) {
                // Nothing was counted, and the event is NOT buffered: it can
                // never be counted in this period.
                throw new UsageQuotaExhaustedException(
                        "usage quota exhausted; the allowance resets at "
                        + (quota[1] != null ? quota[1] : "an unknown time"),
                        quota[0], quota[1]);
            }
            if (r.status == 401 || r.status == 403)
                throw new SawabonaException("usage tracking authorization failed: " + r.status);
            if (r.status < 200 || r.status >= 300)
                throw new SawabonaException("usage tracking failed: " + r.status);
            Object jo = Json.parse(r.body);
            Map<String,Object> j = (jo instanceof Map) ? castMap(jo) : Map.of();
            return new Usage(
                    j.get("status") instanceof String s ? s : "ok",
                    j.get("message") instanceof String m ? m : "",
                    Cache.asLong(j.get("current_usage"), -1),
                    Cache.asLong(j.get("usage_limit"), -1));
        } catch (SawabonaException e) {
            throw e;
        } catch (Exception e) {
            // Transport failure AFTER a possible server commit (dropped response):
            // buffer under the live key so a later replay dedups rather than
            // re-bills.
            // "Tracked locally" was returned whatever happened, including when
            // nothing had been written. The caller then dropped an event it
            // believed was safe.
            if (!cache.rebufferDelta(eventType, quantity, liveKey)) {
                throw new SawabonaException(
                        "Usage could not be tracked: the server is unreachable AND the "
                        + "event could not be recorded locally, so it is lost unless you "
                        + "retry it.");
            }
            return new Usage("offline", "Usage tracked locally", -1, -1);
        }
    }

    /** Which signed limit each event type is counted against. One table, so
     *  the limit of a spelling and the spellings of a limit cannot disagree. */
    private static final Map<String,String> SIGNED_LIMIT_FOR_EVENT = Map.of(
            "api_call", "api_calls_month", "api_calls", "api_calls_month",
            "device", "devices", "devices", "devices");

    /** The signed limit an event type is counted against, or null if none is. */
    private static String signedLimitForEvent(String eventType) {
        return SIGNED_LIMIT_FOR_EVENT.get(eventType);
    }

    /**
     * Optimistic local pre-check: can {@code quantity} more units fit under the
     * signed limit, as far as this client knows?
     *
     * <p>This is not the engine's answer. It compares the signed monthly limit
     * with the usage this client has buffered offline and not yet sent. It does
     * not know what the engine has already counted this period — usage sent and
     * acknowledged earlier, usage from other devices — nor that the month rolled
     * over. So it can answer {@code true} to an event the engine will refuse.
     * The engine's {@code 429 quota_exhausted} on {@link #trackUsage} is the
     * decision; use this to skip work that is certainly over the limit, never to
     * prove there is room.
     *
     * <p>The cache file is sealed with a key derivable on this machine, so the
     * number it carries is the limited party's own writing. The limit therefore
     * comes from a re-verified {@code entitlements.limits}: a number caps, a
     * signed null is unlimited, and everything else — no envelope, no pinned
     * key, an event with no signed limit, a limit the engine did not sign —
     * fails closed. Also false after this client refused its licence, until an
     * online validation succeeds.
     */
    @SuppressWarnings("unchecked")
    public boolean checkQuota(String eventType, long quantity) {
        if (cacheRejected) return false; // refused by this client; only an online validation lifts it
        Map<String,Object> e = cache.load();
        if (e == null) return false;
        String limitName = signedLimitForEvent(eventType);
        Object envelope = e.get("signed_entitlement");
        if (limitName == null || envelope == null || trustedKeys.isEmpty()) return false;

        Entitlement.Claims claims;
        try {
            claims = Entitlement.verify(envelope, trustedKeys, entitlementClock.getAsLong());
            assertEntitlementIsOurs(claims, null, (String) e.get("license_id"), true);
        } catch (LicenseInvalidException ex) {
            return false;
        }
        Map<String,Object> ent = claims.entitlements();
        if (ent == null || !(ent.get("limits") instanceof Map<?,?> lm)) return false;
        Map<String,Object> limits = (Map<String,Object>) lm;
        if (!limits.containsKey(limitName)) return false;   // not signed -> no allowance
        Object limit = limits.get(limitName);
        if (limit == null) return true;                     // signed as unlimited
        if (!(limit instanceof Number n)) return false;
        // Every bucket, in BOTH files: the spool holds what is buffered now, and
        // an entry written before it existed may still carry some. A quota that
        // counted one of the two would let usage through. And under EVERY
        // spelling that shares this signed limit: "api_call" and "api_calls"
        // are one allowance, so usage buffered under either counts against it.
        // Each bucket keeps its spelling and its key; the replay is untouched.
        Map<String,Object> all = cache.allBufferedDeltas();
        long current = 0;
        for (Map.Entry<String,String> alias : SIGNED_LIMIT_FOR_EVENT.entrySet())
            if (alias.getValue().equals(limitName)) current += Cache.bufferedUnits(all, alias.getKey());
        return current + quantity <= n.longValue();
    }

    public boolean hasFeature(String feature) { return features.contains(feature); }

    /**
     * Delete the cached token and clear the in-memory licence.
     *
     * The in-memory licence is gone before any file is touched, and the cache
     * stays unusable to this client until an online validation succeeds.
     *
     * @throws SawabonaException when the files could not be removed (the
     *         {@link java.io.IOException} is its cause) — the licence is dropped
     *         either way.
     */
    public void invalidateCache() {
        java.io.IOException failure = revoke();
        if (failure != null) {
            throw new SawabonaException("the licence was dropped, but its cache files could not be removed: "
                    + failure.getMessage(), failure);
        }
    }

    /**
     * The one way this client drops its licence.
     *
     * Memory is cleared FIRST, before any file is touched: while the files are
     * being removed — or if removing them fails — {@link #hasFeature} must
     * already answer no. The cache is then marked refused, so whatever the
     * removal leaves behind is never served by this client. Returns the
     * removal failure, or null.
     */
    private java.io.IOException revoke() {
        features = List.of();
        bearer = null;
        cacheRejected = true;
        awaitingRevalidation = false;
        try {
            cache.invalidate();
            return null;
        } catch (java.io.IOException failure) {
            return failure;
        }
    }

    /** {@link #revoke()}, with any cleanup failure attached to {@code refusal}
     *  rather than thrown in its place. Returns {@code refusal}, to throw. */
    private <E extends SawabonaException> E revoked(E refusal) {
        java.io.IOException failure = revoke();
        if (failure != null) refusal.attachCacheCleanupError(failure);
        return refusal;
    }

    @SuppressWarnings("unchecked")
    private static Map<String,Object> castMap(Object o) { return (Map<String,Object>) o; }

    /**
     * Build a refusal carrying the engine's own envelope.
     *
     * A refusal a customer can act on has to say WHICH refusal it is. The engine
     * answers {error, message, status, reason}: `reason` is the stable machine code a
     * caller branches on, `message` the sentence it shows (the legacy envelope put
     * the sentence in `error`; see {@link #engineSentence}). A body that is not the envelope
     * yields the message alone — absent is honest, and a fabricated code would be
     * branched on.
     */
    private static LicenseInvalidException refusal(String message, int status, String body) {
        Object parsed = null;
        try {
            parsed = Json.parse(body);
        } catch (RuntimeException e) {
            // A non-JSON body is not fatal; the status alone still says which refusal.
        }
        return new LicenseInvalidException(message, status, engineSentence(parsed), engineReason(parsed));
    }

    /**
     * The human sentence of a parsed engine refusal body, or {@code null}.
     *
     * <p>The engine answers a refusal as {@code {error, message, status, reason}}:
     * {@code message} is the sentence for a person, {@code reason} the stable
     * machine code, and {@code error} a generic code such as {@code bad_request}.
     * A body with no {@code message} but a sentence in {@code error} is still
     * read. So the sentence is
     * {@code message} first and {@code error} only as a fallback. Public so that
     * {@link dev.sawabona.sdk.billing.BillingClient} reads refusals by the same
     * rule, as it does {@link #isProductionEnvironment()}.
     */
    public static String engineSentence(Object parsed) {
        if (parsed instanceof java.util.Map<?, ?> map) {
            for (String field : new String[]{"message", "error"}) {
                if (map.get(field) instanceof String s && !s.isBlank()) return s.trim();
            }
        }
        return null;
    }

    /**
     * The engine's stable refusal code, or {@code null} when it named none. Only
     * {@code reason}: {@code error} is either prose or a code too generic to
     * branch on.
     */
    public static String engineReason(Object parsed) {
        if (parsed instanceof java.util.Map<?, ?> map
                && map.get("reason") instanceof String r && !r.isBlank()) {
            return r.trim();
        }
        return null;
    }
}
