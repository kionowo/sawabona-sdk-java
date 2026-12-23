package dev.sawabona.sdk.billing;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import dev.sawabona.sdk.Json;
import dev.sawabona.sdk.SawabonaException;

import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * The billing client against a local engine stand-in. Every method is checked
 * for the shape it reads, the refusal it reports, and the one request contract
 * they share: the API key in an {@code ApiKey} Authorization header, the
 * provider always named, and the key never sent to a URL that would not
 * protect it.
 *
 * <p>Standalone: nothing here computes a proof, so no native kernel is used.
 */
public final class BillingClientTest {

    static int fails = 0;
    static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    static final String KEY = "sk_test_billing";
    static final Instant PERIOD_END = Instant.parse("2027-01-31T00:00:00Z");

    /** One canned answer, and a record of the request that received it. */
    static final class Engine implements AutoCloseable {
        final int status;
        final String reply;
        final HttpServer server;
        final AtomicInteger hits = new AtomicInteger();
        volatile String method, path, query, auth, contentType;
        volatile Map<String,Object> body;

        Engine(int status, String reply) throws Exception {
            this.status = status;
            this.reply = reply;
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", this::handle);
            server.start();
        }

        @SuppressWarnings("unchecked")
        void handle(HttpExchange ex) throws java.io.IOException {
            hits.incrementAndGet();
            method = ex.getRequestMethod();
            path = ex.getRequestURI().getPath();
            query = ex.getRequestURI().getRawQuery();
            auth = ex.getRequestHeaders().getFirst("Authorization");
            contentType = ex.getRequestHeaders().getFirst("Content-Type");
            String raw = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            body = raw.isEmpty() ? null : (Map<String,Object>) Json.parse(raw);
            byte[] b = reply.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(status, b.length == 0 ? -1 : b.length);
            if (b.length > 0) ex.getResponseBody().write(b);
            ex.close();
        }

        String url() { return "http://127.0.0.1:" + server.getAddress().getPort(); }
        BillingClient client() { return new BillingClient(url() + "/", KEY, Duration.ofSeconds(3)); }
        @Override public void close() { server.stop(0); }
    }

    static String refusalFor(Runnable r) {
        try { r.run(); return null; } catch (SawabonaException e) { return e.getMessage(); }
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && args[0].equals(PROBE)) {
            probeEnvironment();
            return;
        }
        shapes();
        refusals();
        guards();
        environment();
        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }

    // ---- the shapes ----

    static void shapes() throws Exception {
        System.out.println("billing: every method reads its answer and sends the key:");

        try (Engine e = new Engine(200, "{\"hosted_checkout\":true,\"one_off_checkout\":false,"
                + "\"billing_portal\":true,\"states_period_end\":true,\"mobile_money\":false,"
                + "\"owns_prices\":true,\"emails_receipt\":true,\"price_id_example\":\"price_1Abc\","
                + "\"changes_plan_in_place\":true,\"meters_usage\":false,\"bills_plan_change_now\":true,"
                + "\"cancels_at_period_end\":true,\"resumes_cancellation\":true,"
                + "\"a_field_added_later\":{\"nested\":[1,2]}}")) {
            BillingClient.PaymentCapabilities caps = e.client().paymentCapabilities("stripe", "acme");
            check("ApiKey sk_test_billing".equals(e.auth), "capabilities: the ApiKey Authorization header");
            check("GET".equals(e.method) && "/api/v1/payment-capabilities".equals(e.path),
                    "capabilities: GET /api/v1/payment-capabilities");
            check("provider=stripe&tenant=acme".equals(e.query), "capabilities: provider and tenant in the query");
            check(caps.equals(new BillingClient.PaymentCapabilities(true, false, true, true, false, true, true,
                    "price_1Abc", true, false, true, true, true)), "capabilities: every field read, unknown ignored");
        }

        // An absent tenant is not sent as `tenant=`, which the engine would read
        // as a tenant named "".
        try (Engine e = new Engine(200, "{\"hosted_checkout\":true}")) {
            e.client().paymentCapabilities("paddle", null);
            check("provider=paddle".equals(e.query), "capabilities: no tenant, none sent");
        }

        try (Engine e = new Engine(200, "{\"provider\":\"stripe\",\"plan_slug\":\"pro\",\"plan_name\":\"Pro\","
                + "\"status\":\"canceling\",\"renews\":false,\"current_period_end\":\"2027-01-31T00:00:00Z\","
                + "\"can_cancel\":false,\"can_resume\":true,\"can_change_plan\":true,"
                + "\"plan_change_billed_now\":true,\"billing_portal\":true}")) {
            BillingClient.Subscription s = e.client().subscription("acme corp", "stripe");
            check("ApiKey sk_test_billing".equals(e.auth), "subscription: the ApiKey Authorization header");
            check("GET".equals(e.method) && "/api/v1/subscription".equals(e.path), "subscription: GET /api/v1/subscription");
            check("tenant=acme+corp&provider=stripe".equals(e.query), "subscription: tenant encoded, provider sent");
            check(s.equals(new BillingClient.Subscription("stripe", "pro", "Pro", "canceling", false, PERIOD_END,
                    false, true, true, true, true)), "subscription: every field read");
            check(s.canceling(), "subscription: canceling() reads the status");
        }

        // A tenant with no plan answers nulls; they read as nulls, not as an error.
        try (Engine e = new Engine(200, "{\"provider\":\"stripe\",\"plan_slug\":null,\"plan_name\":null,"
                + "\"status\":\"canceled\",\"renews\":false,\"current_period_end\":null,\"can_cancel\":false,"
                + "\"can_resume\":false,\"can_change_plan\":false,\"plan_change_billed_now\":false,"
                + "\"billing_portal\":false}")) {
            BillingClient.Subscription s = e.client().subscription("acme", "stripe");
            check(s.planSlug() == null && s.planName() == null && s.currentPeriodEnd() == null
                    && "canceled".equals(s.status()), "subscription: nulls read as null");
        }

        // An offset is RFC 3339 too.
        try (Engine e = new Engine(200, "{\"status\":\"active\",\"renews\":true,"
                + "\"current_period_end\":\"2027-01-31T01:00:00+01:00\"}")) {
            BillingClient.Renewal r = e.client().resume("acme", "paddle");
            check("POST".equals(e.method) && "/api/v1/subscription/resume".equals(e.path),
                    "resume: POST /api/v1/subscription/resume");
            check("ApiKey sk_test_billing".equals(e.auth), "resume: the ApiKey Authorization header");
            check(Map.of("tenant", "acme", "provider", "paddle").equals(e.body), "resume: tenant and provider in the body");
            check("active".equals(r.status()) && r.renews() && PERIOD_END.equals(r.currentPeriodEnd()),
                    "resume: status, renews and the period end (an offset read as the same instant)");
        }

        try (Engine e = new Engine(200, "{\"status\":\"canceling\",\"renews\":false,"
                + "\"current_period_end\":\"2027-01-31T00:00:00Z\"}")) {
            BillingClient.Renewal r = e.client().cancel("acme", "stripe");
            check("POST".equals(e.method) && "/api/v1/subscription/cancel".equals(e.path),
                    "cancel: POST /api/v1/subscription/cancel");
            check("ApiKey sk_test_billing".equals(e.auth), "cancel: the ApiKey Authorization header");
            check("application/json".equals(e.contentType), "cancel: a JSON body");
            check(Map.of("tenant", "acme", "provider", "stripe").equals(e.body), "cancel: tenant and provider in the body");
            check("canceling".equals(r.status()) && !r.renews() && PERIOD_END.equals(r.currentPeriodEnd()),
                    "cancel: canceling, not renewing, access to the period end");
        }

        try (Engine e = new Engine(200, "{\"from_plan\":\"basic\",\"to_plan\":\"pro\",\"effective\":\"at_renewal\","
                + "\"effective_at\":\"2027-01-31T00:00:00Z\"}")) {
            BillingClient.PlanChange pc = e.client().changePlan("acme", "pro", BillingClient.BillingInterval.ANNUAL, "stripe");
            check("POST".equals(e.method) && "/api/v1/subscription/plan".equals(e.path),
                    "changePlan: POST /api/v1/subscription/plan");
            check("ApiKey sk_test_billing".equals(e.auth), "changePlan: the ApiKey Authorization header");
            Map<String,Object> want = new LinkedHashMap<>();
            want.put("tenant", "acme");
            want.put("plan_slug", "pro");
            want.put("billing_interval", "annual");
            want.put("provider", "stripe");
            check(want.equals(e.body), "changePlan: tenant, plan_slug, billing_interval and provider in the body");
            check(pc.equals(new BillingClient.PlanChange("basic", "pro", "at_renewal", PERIOD_END)) && !pc.immediate(),
                    "changePlan: from, to, when");
        }

        try (Engine e = new Engine(200, "{\"portal_url\":\"https://billing.stripe.com/p/session/abc\"}")) {
            String url = e.client().billingPortal("acme", "https://app.example.com/account", "stripe");
            check("POST".equals(e.method) && "/api/v1/billing-portal".equals(e.path), "billingPortal: POST /api/v1/billing-portal");
            check("ApiKey sk_test_billing".equals(e.auth), "billingPortal: the ApiKey Authorization header");
            check(Map.of("tenant", "acme", "return_url", "https://app.example.com/account", "provider", "stripe")
                    .equals(e.body), "billingPortal: tenant, return_url and provider in the body");
            check("https://billing.stripe.com/p/session/abc".equals(url), "billingPortal: the portal URL");
        }

        // No subscription to manage is a page state, not a failure.
        try (Engine e = new Engine(404, "{\"error\":\"No subscription to manage\",\"reason\":\"no_subscription\"}")) {
            String url = "unset";
            String thrown = null;
            try { url = e.client().billingPortal("acme", "https://app.example.com", "stripe"); }
            catch (SawabonaException ex) { thrown = ex.getMessage(); }
            check(thrown == null && url == null, "billingPortal: a 404 is null, not an exception");
        }
    }

    // ---- refusals ----

    static void refusals() throws Exception {
        System.out.println("billing: a refusal says which refusal it is:");

        Map<String,Consumer<BillingClient>> calls = new LinkedHashMap<>();
        calls.put("paymentCapabilities", c -> c.paymentCapabilities("stripe", null));
        calls.put("subscription", c -> c.subscription("acme", "stripe"));
        calls.put("cancel", c -> c.cancel("acme", "stripe"));
        calls.put("resume", c -> c.resume("acme", "stripe"));
        calls.put("changePlan", c -> c.changePlan("acme", "pro", BillingClient.BillingInterval.MONTHLY, "stripe"));
        calls.put("billingPortal", c -> c.billingPortal("acme", "https://app.example.com", "stripe"));
        for (Map.Entry<String,Consumer<BillingClient>> call : calls.entrySet()) {
            try (Engine e = new Engine(409,
                    "{\"error\":\"The subscription is already set to cancel\",\"reason\":\"already_canceling\"}")) {
                BillingRefusedException got = null;
                try { call.getValue().accept(e.client()); }
                catch (BillingRefusedException ex) { got = ex; }
                check(got != null && got.status() == 409 && "already_canceling".equals(got.reason())
                        && "The subscription is already set to cancel".equals(got.getMessage()),
                        call.getKey() + ": 409 refusal with status, reason and message");
            }
        }

        // The other statuses the contract uses, a 404 from anything but the portal included.
        // Both shapes the engine answers: the legacy one, where error is the
        // sentence, and the current one, where error is a generic code and the
        // sentence is message. The sentence shown is the sentence in both.
        String[] shapes = {
            "{\"error\":\"Nothing to resume\",\"reason\":\"some_reason\"}",
            "{\"error\":\"bad_request\",\"message\":\"Nothing to resume\",\"status\":400,\"reason\":\"some_reason\"}",
        };
        for (String shape : shapes) {
            for (int status : new int[]{400, 402, 404, 409, 501, 502, 503}) {
                try (Engine e = new Engine(status, shape)) {
                    BillingRefusedException got = null;
                    try { e.client().subscription("acme", "stripe"); }
                    catch (BillingRefusedException ex) { got = ex; }
                    check(got != null && got.status() == status && "some_reason".equals(got.reason())
                                    && "Nothing to resume".equals(got.getMessage()),
                            "subscription: " + status + " is a refusal with the sentence, " + shape);
                }
            }
        }

        // A load balancer answering in the engine's place has no envelope.
        try (Engine e = new Engine(502, "<html><body>Bad Gateway</body></html>")) {
            BillingRefusedException got = null;
            try { e.client().cancel("acme", "stripe"); }
            catch (BillingRefusedException ex) { got = ex; }
            check(got != null && got.status() == 502 && got.reason() == null && got.getMessage().contains("502"),
                    "no envelope: a refusal with no reason and a message naming the status");
        }

        // The engine's auth layer answers {error: code, message: sentence,
        // status} and no reason: the sentence is the message, no reason invented.
        try (Engine e = new Engine(401,
                "{\"error\":\"unauthorized\",\"message\":\"Unauthorized: Invalid API key\",\"status\":401}")) {
            BillingRefusedException got = null;
            try { e.client().subscription("acme", "stripe"); }
            catch (BillingRefusedException ex) { got = ex; }
            check(got != null && got.status() == 401 && got.reason() == null
                    && "Unauthorized: Invalid API key".equals(got.getMessage()),
                    "an authentication refusal: the engine's sentence, no reason");
        }

        try (Engine e = new Engine(400, "{\"error\":\"tenant is required\"}")) {
            BillingRefusedException got = null;
            try { e.client().subscription("acme", "stripe"); }
            catch (BillingRefusedException ex) { got = ex; }
            check(got != null && got.reason() == null && "tenant is required".equals(got.getMessage()),
                    "no reason: the engine's sentence is kept");
        }

        // Nothing answered: not the engine's decision, and must not look like one.
        Engine dead = new Engine(200, "{}");
        BillingClient toDead = dead.client();
        dead.close();
        SawabonaException transport = null;
        try { toDead.subscription("acme", "stripe"); }
        catch (SawabonaException ex) { transport = ex; }
        check(transport != null && !(transport instanceof BillingRefusedException)
                && transport.getCause() instanceof java.io.IOException,
                "a dead engine is a transport failure with its cause, not a refusal");
        check(transport != null && !transport.getMessage().contains("acme"), "the transport failure does not carry the query");

        try (Engine e = new Engine(200, "not json")) {
            SawabonaException got = null;
            try { e.client().subscription("acme", "stripe"); }
            catch (SawabonaException ex) { got = ex; }
            check(got != null && !(got instanceof BillingRefusedException), "an unreadable 2xx is an error, not a refusal");
        }

        // A redirect is not followed: 307 re-sends the request, key included.
        try (Engine elsewhere = new Engine(200, "{\"status\":\"active\",\"renews\":true}");
             Engine e = new Engine(307, "")) {
            e.server.removeContext("/");
            e.server.createContext("/", ex -> {
                ex.getResponseHeaders().add("Location", elsewhere.url() + ex.getRequestURI().getPath());
                ex.sendResponseHeaders(307, -1);
                ex.close();
            });
            BillingRefusedException got = null;
            try { e.client().resume("acme", "stripe"); }
            catch (BillingRefusedException ex) { got = ex; }
            check(got != null && got.status() == 307, "a redirect comes back as a refusal naming it");
            check(elsewhere.hits.get() == 0, "the request did not reach the redirect target");
        }
    }

    // ---- guards ----

    static void guards() throws Exception {
        System.out.println("billing: the key is refused to anything that would not protect it:");

        for (String key : new String[]{null, "", "   "}) {
            String r = refusalFor(() -> new BillingClient("https://api.sawabona.dev", key));
            check(r != null && r.contains("apiKey is required"), "an empty API key is refused: [" + key + "]");
        }

        Map<String,String> refused = new LinkedHashMap<>();
        refused.put("http://api.sawabona.dev", "must use https");
        refused.put("http://192.168.1.10:8080", "must use https");
        refused.put("http://localtest.me:8080", "must use https"); // a name, whatever it resolves to
        refused.put("ftp://api.sawabona.dev", "scheme must be https");
        refused.put("api.sawabona.dev", "absolute URL");
        refused.put("", "baseUrl is required");
        refused.put("https://user:pw@api.sawabona.dev", "user information");
        refused.put("https://127.0.0.1@evil.example.com", "user information");
        for (Map.Entry<String,String> c : refused.entrySet()) {
            String r = refusalFor(() -> new BillingClient(c.getKey(), KEY));
            check(r != null && r.contains(c.getValue()) && !r.contains(KEY),
                    "refused, saying \"" + c.getValue() + "\": " + c.getKey());
        }
        for (String url : new String[]{"https://api.sawabona.dev", "https://api.sawabona.dev/",
                "http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"}) {
            check(refusalFor(() -> new BillingClient(url, KEY)) == null, "accepted: " + url);
        }

        HttpClient follows = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build();
        String r = refusalFor(() -> new BillingClient("https://api.sawabona.dev", KEY, null, follows));
        check(r != null && r.contains("must not follow redirects"), "a caller's client that follows redirects is refused");
        HttpClient own = HttpClient.newHttpClient();
        check(refusalFor(() -> new BillingClient("https://api.sawabona.dev", KEY, null, own)) == null,
                "a caller's client that does not follow redirects is accepted");

        // provider has no default, and nothing leaves with an argument missing.
        try (Engine e = new Engine(200, "{}")) {
            BillingClient c = e.client();
            Map<String,Runnable> missing = new LinkedHashMap<>();
            missing.put("paymentCapabilities without provider", () -> c.paymentCapabilities(null, "acme"));
            missing.put("subscription without provider", () -> c.subscription("acme", ""));
            missing.put("subscription without tenant", () -> c.subscription(null, "stripe"));
            missing.put("cancel without provider", () -> c.cancel("acme", null));
            missing.put("resume without provider", () -> c.resume("acme", " "));
            missing.put("changePlan without provider", () -> c.changePlan("acme", "pro", BillingClient.BillingInterval.MONTHLY, null));
            missing.put("changePlan without plan", () -> c.changePlan("acme", "", BillingClient.BillingInterval.MONTHLY, "stripe"));
            missing.put("changePlan without interval", () -> c.changePlan("acme", "pro", null, "stripe"));
            missing.put("billingPortal without provider", () -> c.billingPortal("acme", "https://x.example", null));
            missing.put("billingPortal without return url", () -> c.billingPortal("acme", null, "stripe"));
            for (Map.Entry<String,Runnable> m : missing.entrySet()) {
                String why = refusalFor(m.getValue());
                check(why != null && why.contains("is required"), m.getKey() + " is refused");
            }
            check(e.hits.get() == 0, "no request left with an argument missing");
        }
    }

    // ---- the environment ----

    static final String PROBE = "--probe-environment";

    /**
     * Production and staging refuse loopback http, and SAWABONA_ENVIRONMENT is
     * the only variable that says so. The environment cannot be changed inside
     * a running JVM, so each case runs this class again in a child JVM with the
     * variables set, as {@link #probeEnvironment()}.
     */
    static void environment() throws Exception {
        System.out.println("billing: loopback http is refused in production and staging:");
        for (String v : new String[]{"production", "prod", "staging", "Staging", " Production "}) {
            String out = probe(Map.of("SAWABONA_ENVIRONMENT", v));
            check(out.contains("loopback refused:") && out.contains("development-only")
                    && out.contains("https accepted"), "SAWABONA_ENVIRONMENT='" + v + "': " + out.trim());
        }
        // ENVIRONMENT and NODE_ENV belong to the host application: they mean
        // nothing to the SDK, and an empty or blank SAWABONA_ENVIRONMENT is unset.
        String[][] notProduction = {
            {"ENVIRONMENT", "production"}, {"NODE_ENV", "production"},
            {"SAWABONA_ENVIRONMENT", ""}, {"SAWABONA_ENVIRONMENT", "  "},
            {"SAWABONA_ENVIRONMENT", "development"},
        };
        for (String[] c : notProduction) {
            Map<String,String> env = new LinkedHashMap<>();
            env.put(c[0], c[1]);
            if (c[0].equals("SAWABONA_ENVIRONMENT")) {
                env.put("ENVIRONMENT", "production");
                env.put("NODE_ENV", "production");
            }
            String out = probe(env);
            check(out.contains("loopback accepted"), env + " is not production: " + out.trim());
        }
    }

    static String probe(Map<String,String> env) throws Exception {
        String java = ProcessHandle.current().info().command().orElse("java");
        ProcessBuilder pb = new ProcessBuilder(java, "--enable-preview", "-cp",
                System.getProperty("java.class.path"), BillingClientTest.class.getName(), PROBE);
        pb.environment().remove("SAWABONA_ENVIRONMENT");
        pb.environment().remove("ENVIRONMENT");
        pb.environment().remove("NODE_ENV");
        pb.environment().putAll(env);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        p.waitFor();
        return out;
    }

    /** Run in the child JVM: what this environment makes of loopback http and of https. */
    static void probeEnvironment() {
        String loop = refusalFor(() -> new BillingClient("http://127.0.0.1:8080", KEY));
        System.out.println(loop == null ? "loopback accepted" : "loopback refused: " + loop);
        String tls = refusalFor(() -> new BillingClient("https://api.sawabona.dev", KEY));
        System.out.println(tls == null ? "https accepted" : "https refused: " + tls);
    }
}
