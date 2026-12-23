package dev.sawabona.sdk.billing;

import dev.sawabona.sdk.Client;
import dev.sawabona.sdk.Json;
import dev.sawabona.sdk.SawabonaException;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Drives an ISV's customer subscriptions through the Sawabona engine: read the
 * subscription, change the plan, cancel at the end of the paid period, resume,
 * and open the payment provider's billing portal.
 *
 * <p><b>SERVER-SIDE ONLY.</b> Every call authenticates with an engine API key,
 * which manages billing for every tenant of the vendor. It belongs on the
 * vendor's own backend and nowhere else: never in a browser, never in the
 * application shipped to end users. {@link Client} is the one that ships inside
 * the app; it carries a licence key, which answers for one customer and cannot
 * change anybody's subscription.
 *
 * <p>Nothing here touches the proof kernel, so a backend using only this class
 * never loads {@code libsawabona_proof_ffi}.
 *
 * <p>Every method takes the provider explicitly. There is no default: a vendor
 * on two providers must say which one it means, and a guess would act on the
 * wrong subscription. Instances are immutable and safe to share across threads.
 */
public final class BillingClient {

    /** Applied to each request when no timeout is given. */
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(10);

    /** How often a plan bills. */
    public enum BillingInterval {
        MONTHLY("monthly"), ANNUAL("annual");

        private final String wire;
        BillingInterval(String wire) { this.wire = wire; }
        /** The value the engine reads. */
        public String wire() { return wire; }
    }

    /**
     * What a payment provider supports, so a portal offers only the buttons
     * that will work. Fields the engine adds later are ignored.
     */
    public record PaymentCapabilities(
            boolean hostedCheckout, boolean oneOffCheckout, boolean billingPortal,
            boolean statesPeriodEnd, boolean mobileMoney, boolean ownsPrices,
            boolean emailsReceipt, String priceIdExample, boolean changesPlanInPlace,
            boolean metersUsage, boolean billsPlanChangeNow, boolean cancelsAtPeriodEnd,
            boolean resumesCancellation) {}

    /**
     * A tenant's subscription with one provider.
     *
     * @param planSlug         null when the tenant has no plan
     * @param planName         null when the tenant has no plan
     * @param status           one of {@code active}, {@code trialing}, {@code past_due},
     *                         {@code paused}, {@code incomplete}, {@code unpaid},
     *                         {@code canceling} (set to stop renewing, still paid for)
     *                         or {@code canceled}
     * @param currentPeriodEnd null when the provider states none
     */
    public record Subscription(
            String provider, String planSlug, String planName, String status, boolean renews,
            Instant currentPeriodEnd, boolean canCancel, boolean canResume, boolean canChangePlan,
            boolean planChangeBilledNow, boolean billingPortal) {
        /** Set to stop renewing, and still paid for until {@link #currentPeriodEnd()}. */
        public boolean canceling() { return "canceling".equals(status); }
    }

    /**
     * The subscription after {@link #cancel} or {@link #resume}.
     *
     * @param currentPeriodEnd when a cancelled subscription's access ends, or the
     *                         next renewal of a resumed one; null when the
     *                         provider states none
     */
    public record Renewal(String status, boolean renews, Instant currentPeriodEnd) {}

    /**
     * The engine's answer to {@link #changePlan}.
     *
     * @param effective {@code immediately} or {@code at_renewal}
     */
    public record PlanChange(String fromPlan, String toPlan, String effective, Instant effectiveAt) {
        public boolean immediate() { return "immediately".equals(effective); }
    }

    private final String baseUrl;
    private final String apiKey;
    private final Duration timeout;
    private final HttpClient http;

    public BillingClient(String baseUrl, String apiKey) {
        this(baseUrl, apiKey, null, null);
    }

    public BillingClient(String baseUrl, String apiKey, Duration timeout) {
        this(baseUrl, apiKey, timeout, null);
    }

    /**
     * @param timeout per request; null selects {@link #DEFAULT_TIMEOUT}
     * @param http    a client of the caller's own (a proxy, custom TLS); null
     *                builds one. It must not follow redirects.
     * @throws SawabonaException on an empty key, a URL the key must not be sent
     *                           to, or an {@code http} client that follows redirects
     */
    public BillingClient(String baseUrl, String apiKey, Duration timeout, HttpClient http) {
        if (apiKey == null || apiKey.isBlank()) {
            throw new SawabonaException("apiKey is required");
        }
        // Checked before the key is assigned: it does not go to anything that
        // would send it over a transport that does not protect it.
        this.baseUrl = checkBaseUrl(baseUrl, Client.isProductionEnvironment());
        this.apiKey = apiKey;
        this.timeout = timeout == null || timeout.isZero() || timeout.isNegative() ? DEFAULT_TIMEOUT : timeout;
        if (http != null) {
            // 307 and 308 re-send the request, key included, so a response would
            // choose where it goes. The JDK default is NEVER; a client set to
            // follow is refused rather than quietly used.
            if (http.followRedirects() != HttpClient.Redirect.NEVER) {
                throw new SawabonaException("the HttpClient given to BillingClient must not follow "
                        + "redirects (HttpClient.Redirect.NEVER): a redirect would re-send the API key "
                        + "to a host this client never checked");
            }
            this.http = http;
        } else {
            HttpClient.Builder builder = HttpClient.newBuilder()
                    .connectTimeout(this.timeout)
                    .followRedirects(HttpClient.Redirect.NEVER);
            // A loopback http URL means "this machine only", and a system proxy
            // undoes that — the licence client's reasoning, with the API key in
            // the licence key's place. https keeps the proxy: TLS protects the
            // key there.
            if (this.baseUrl.toLowerCase().startsWith("http://")) {
                builder = builder.proxy(HttpClient.Builder.NO_PROXY);
            }
            this.http = builder.build();
        }
    }

    /**
     * The licence client's URL rule with the API key in the licence key's place:
     * https, or http to this machine outside production. Unlike the licence
     * client there is no opt-in for plain HTTP further away — the key manages
     * billing for every tenant, so no network it crosses in the clear is
     * acceptable.
     *
     * @param production whether SAWABONA_ENVIRONMENT says production
     *                   ({@link Client#isProductionEnvironment()})
     */
    static String checkBaseUrl(String baseUrl, boolean production) {
        String url = baseUrl == null ? "" : baseUrl.trim();
        while (url.endsWith("/")) url = url.substring(0, url.length() - 1);
        if (url.isEmpty()) throw new SawabonaException("baseUrl is required");
        URI parsed;
        try {
            parsed = new URI(url);
        } catch (URISyntaxException e) {
            throw new SawabonaException("baseUrl must be an absolute URL with a scheme and a host, got " + baseUrl);
        }
        String scheme = parsed.getScheme() == null ? "" : parsed.getScheme().toLowerCase();
        String host = parsed.getHost();
        if (scheme.isEmpty() || host == null || host.isEmpty()) {
            throw new SawabonaException("baseUrl must be an absolute URL with a scheme and a host, got " + baseUrl);
        }
        // `a@b` is host `b` with user `a`, the opposite of how it reads; and the
        // API key is the credential, so nothing belongs there.
        if (parsed.getRawUserInfo() != null) {
            throw new SawabonaException("baseUrl must not carry user information, and " + baseUrl + " does");
        }
        if (scheme.equals("https")) return url;
        if (!scheme.equals("http")) {
            throw new SawabonaException("baseUrl scheme must be https, got " + scheme);
        }
        if (!Client.isLoopbackHost(host)) {
            throw new SawabonaException("baseUrl must use https, got " + url + ". The API key travels "
                    + "in the Authorization header, so plain HTTP hands it to anyone on the path; "
                    + "http is accepted for a loopback address only");
        }
        if (production) {
            throw new SawabonaException("baseUrl must use https when SAWABONA_ENVIRONMENT is production, "
                    + "prod or staging, got " + url + ". Plain http to a loopback address is a "
                    + "development-only allowance");
        }
        return url;
    }

    /**
     * What {@code provider} supports.
     *
     * @param tenant optional: that tenant's view where the engine distinguishes; null to omit
     */
    public PaymentCapabilities paymentCapabilities(String provider, String tenant) {
        required("provider", provider);
        String query = "provider=" + enc(provider) + (tenant == null || tenant.isEmpty() ? "" : "&tenant=" + enc(tenant));
        Map<String,Object> m = send("GET", "/api/v1/payment-capabilities?" + query, null);
        return new PaymentCapabilities(
                bool(m, "hosted_checkout"), bool(m, "one_off_checkout"), bool(m, "billing_portal"),
                bool(m, "states_period_end"), bool(m, "mobile_money"), bool(m, "owns_prices"),
                bool(m, "emails_receipt"), str(m, "price_id_example"), bool(m, "changes_plan_in_place"),
                bool(m, "meters_usage"), bool(m, "bills_plan_change_now"), bool(m, "cancels_at_period_end"),
                bool(m, "resumes_cancellation"));
    }

    /** {@code tenant}'s subscription with {@code provider}. */
    public Subscription subscription(String tenant, String provider) {
        required("tenant", tenant);
        required("provider", provider);
        Map<String,Object> m = send("GET",
                "/api/v1/subscription?tenant=" + enc(tenant) + "&provider=" + enc(provider), null);
        return new Subscription(
                str(m, "provider"), str(m, "plan_slug"), str(m, "plan_name"), str(m, "status"),
                bool(m, "renews"), instant(m, "current_period_end"), bool(m, "can_cancel"),
                bool(m, "can_resume"), bool(m, "can_change_plan"), bool(m, "plan_change_billed_now"),
                bool(m, "billing_portal"));
    }

    /**
     * Stops {@code tenant}'s subscription from renewing. Not a refund and not
     * an immediate cut-off: the customer keeps access until the end of the
     * period they have paid for, and {@link #resume} undoes it until then.
     */
    public Renewal cancel(String tenant, String provider) {
        return renewal("/api/v1/subscription/cancel", tenant, provider);
    }

    /** Undoes a {@link #cancel} while the paid period still runs. */
    public Renewal resume(String tenant, String provider) {
        return renewal("/api/v1/subscription/resume", tenant, provider);
    }

    private Renewal renewal(String path, String tenant, String provider) {
        required("tenant", tenant);
        required("provider", provider);
        Map<String,Object> body = new LinkedHashMap<>();
        body.put("tenant", tenant);
        body.put("provider", provider);
        Map<String,Object> m = send("POST", path, body);
        return new Renewal(str(m, "status"), bool(m, "renews"), instant(m, "current_period_end"));
    }

    /**
     * Moves {@code tenant} to {@code planSlug}. Whether it takes hold now or at
     * renewal is the provider's rule, not the caller's choice: read
     * {@link PlanChange#effective()}, and {@link Subscription#planChangeBilledNow()}
     * beforehand to warn the customer when the change is charged at once.
     */
    public PlanChange changePlan(String tenant, String planSlug, BillingInterval interval, String provider) {
        required("tenant", tenant);
        required("planSlug", planSlug);
        if (interval == null) throw new SawabonaException("interval is required");
        required("provider", provider);
        Map<String,Object> body = new LinkedHashMap<>();
        body.put("tenant", tenant);
        body.put("plan_slug", planSlug);
        body.put("billing_interval", interval.wire());
        body.put("provider", provider);
        Map<String,Object> m = send("POST", "/api/v1/subscription/plan", body);
        return new PlanChange(str(m, "from_plan"), str(m, "to_plan"), str(m, "effective"),
                instant(m, "effective_at"));
    }

    /**
     * A one-time URL to the provider's billing portal for {@code tenant}, which
     * sends the customer back to {@code returnUrl}. Redirect the customer's
     * browser to it; do not store it.
     *
     * @return the URL, or null when the tenant has no subscription to manage —
     *         the engine's 404. That is an ordinary state for a portal page to
     *         render, not a failure, so it is not thrown.
     */
    public String billingPortal(String tenant, String returnUrl, String provider) {
        required("tenant", tenant);
        required("returnUrl", returnUrl);
        required("provider", provider);
        Map<String,Object> body = new LinkedHashMap<>();
        body.put("tenant", tenant);
        body.put("return_url", returnUrl);
        body.put("provider", provider);
        try {
            return str(send("POST", "/api/v1/billing-portal", body), "portal_url");
        } catch (BillingRefusedException e) {
            if (e.status() == 404) return null;
            throw e;
        }
    }

    // ---- transport ----

    /**
     * Sends one request and returns the 2xx answer's object. A non-2xx answer
     * throws {@link BillingRefusedException}; anything that stops the request
     * completing throws a plain {@link SawabonaException}, never a refusal.
     */
    private Map<String,Object> send(String method, String pathAndQuery, Map<String,Object> body) {
        String where = method + " " + pathOnly(pathAndQuery);
        HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(baseUrl + pathAndQuery))
                .timeout(timeout)
                .header("Authorization", "ApiKey " + apiKey)
                .header("Accept", "application/json");
        if (body != null) {
            req.header("Content-Type", "application/json")
               .method(method, HttpRequest.BodyPublishers.ofString(Json.write(body), StandardCharsets.UTF_8));
        } else {
            req.method(method, HttpRequest.BodyPublishers.noBody());
        }
        HttpResponse<String> resp;
        try {
            resp = http.send(req.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new SawabonaException("sawabona billing: " + where + " did not complete: " + e, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SawabonaException("sawabona billing: " + where + " was interrupted", e);
        }
        int status = resp.statusCode();
        if (status < 200 || status > 299) throw refusal(status, resp.body());
        try {
            Object parsed = Json.parse(resp.body());
            if (parsed instanceof Map<?,?> map) {
                @SuppressWarnings("unchecked")
                Map<String,Object> m = (Map<String,Object>) map;
                return m;
            }
        } catch (RuntimeException e) {
            throw new SawabonaException("sawabona billing: unreadable response to " + where, e);
        }
        throw new SawabonaException("sawabona billing: unreadable response to " + where + ": not a JSON object");
    }

    /**
     * Reads the engine's refusal envelope with the shared rule
     * ({@link Client#engineSentence}, {@link Client#engineReason}): the sentence
     * is {@code message}, else the legacy {@code error} sentence, and the code is
     * {@code reason} only — on the current envelope {@code error} is a generic
     * code such as {@code bad_request}, neither shown nor branched on. Whatever answered
     * may not be the engine — a load balancer's 502 page has no envelope — so a
     * body that does not parse still yields a refusal, with a message naming
     * the status.
     */
    static BillingRefusedException refusal(int status, String body) {
        Object parsed = null;
        try {
            parsed = Json.parse(body);
        } catch (RuntimeException notJson) {
            // a proxy's page, or nothing at all: the status is all there is
        }
        String sentence = Client.engineSentence(parsed);
        String message = sentence != null ? sentence : "the engine refused the request with HTTP " + status;
        return new BillingRefusedException(status, Client.engineReason(parsed), message);
    }

    // ---- helpers ----

    private static void required(String name, String value) {
        if (value == null || value.isBlank()) throw new SawabonaException(name + " is required");
    }

    private static String enc(String v) { return URLEncoder.encode(v, StandardCharsets.UTF_8); }

    /** The query holds tenant ids, the vendor's customers; they need not reach every log line. */
    private static String pathOnly(String pathAndQuery) {
        int q = pathAndQuery.indexOf('?');
        return q < 0 ? pathAndQuery : pathAndQuery.substring(0, q);
    }

    private static boolean bool(Map<String,Object> m, String k) { return Boolean.TRUE.equals(m.get(k)); }

    private static String str(Map<String,Object> m, String k) {
        return m.get(k) instanceof String s ? s : null;
    }

    /** RFC 3339, with {@code Z} or an offset; null when absent or null. */
    private static Instant instant(Map<String,Object> m, String k) {
        String s = str(m, k);
        if (s == null) return null;
        try {
            return OffsetDateTime.parse(s).toInstant();
        } catch (DateTimeParseException e) {
            throw new SawabonaException("sawabona billing: " + k + " is not an RFC 3339 time: " + s, e);
        }
    }
}
