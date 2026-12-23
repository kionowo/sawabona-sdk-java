# Sawabona Java SDK

A Java client for the [Sawabona](https://sawabona.dev) licensing platform.

The geometric proof is computed by the shared `sawabona-proof` kernel through
its C ABI (`libsawabona_proof_ffi`) using the Foreign Function & Memory API —
**the same code** every other SDK runs — so proofs are byte-identical. HTTP
(`java.net.http`), HMAC/SHA-256 (`javax.crypto` / `MessageDigest`), Base64 and a
tiny built-in JSON parser are all from the JDK; the SDK has **no third-party
dependencies**.

## Requirements

- JDK 21. The binding uses the Foreign Function & Memory API as JDK 21
  previews it, hence `--enable-preview` when compiling and when running (with
  `--enable-native-access=ALL-UNNAMED`). Classes compiled with preview features
  run only on the JDK release they were compiled for, and JDK 22 renamed part
  of that API (`allocateUtf8String`), so JDK 22 and later do not build it as it
  stands.
- `libsawabona_proof_ffi` built from the `sawabona` repository. Point the SDK at
  it with `-Dsawabona.ffi.lib=/path/to/libsawabona_proof_ffi.so`, or place it on
  the OS loader path (`LD_LIBRARY_PATH` on Linux) and rely on the mapped name.
  `java.library.path` is not consulted.

## Getting the source

It is not on Maven Central or any other package registry. The SDK binds the
proof kernel, which is built from the engine's repository, so the two are
checked out side by side — the Makefile looks
for the engine at `../sawabona`:

```sh
git clone https://github.com/kionowo/sawabona.git
git clone https://github.com/kionowo/sawabona-sdk-java.git
cd sawabona-sdk-java
```

Cloned alone, `make` stops at `cd: can't cd to ../sawabona`. With the engine elsewhere, pass `SAWABONA_FFI_DIR=/path/to/sawabona` to `make`.

## Build & test

```sh
make test     # builds the kernel C ABI, compiles, runs the KAT + offline checks
```

## Usage

```java
import dev.sawabona.sdk.*;

Client.Config cfg = new Client.Config();
cfg.serverUrl   = "https://api.sawabona.dev";
cfg.licenseKey  = "saw_...";
cfg.productSlug = "my-product";

Client client = new Client(cfg);
try {
    Client.Validation v = client.validate();
    if (v.valid()) {
        System.out.println("plan=" + v.plan() + " source=" + v.source());
        if (v.hasFeature("advanced_export")) { /* ... */ }
    }
    Client.Usage u = client.trackUsage("api_call", 1, null);
    if (u.offline()) { /* recorded locally; flushed on a later online call */ }
    if (!client.checkQuota("api_call", 1)) { /* over quota */ }
} catch (LicenseInvalidException e) {
    // HTTP 400/401/403/404 — licence dropped, not retryable.
    // e.cacheCleanupError() is non-null if the cache files could not be removed.
} catch (SawabonaException e) {
    // transport/server error
}
```

The licence key and the product slug are yours. `https://api.sawabona.dev` is
the engine Sawabona hosts, and its signing key is built into the SDK, so there
is nothing to configure. A self-hosted engine signs with its own key, which you
pin (see "Trust and production" below).

## Behaviour

**Signed entitlements are required everywhere.** Every answer the client acts
on, online or from the offline cache, is an Ed25519 entitlement it verified
against a trust anchor: the hosted engine's built-in key, or the key you pin
for your own engine. See "Trust and production" below.

Otherwise identical to the other SDKs: online-first `validate()` with retry/backoff,
authoritative `features`/`plan` from the **verified signed entitlement** (or, under
the development opt-in `allowUnsignedFallback` only, the JWT claims), `400/401/403/404` →
`LicenseInvalidException` (cache invalidated), cache fallback within the offline
grace window; `trackUsage` with `Bearer` auth + offline-delta fallback;
an optimistic local `checkQuota` (signed limit minus usage buffered offline —
it does not see what the engine already counted, and the engine's
`429 quota_exhausted` on `trackUsage` is the decision); one HMAC-sealed JSON
cache file per license.

**A refused licence is dropped at once.** A refusal is a server denial
(`400/401/403/404`) or a cached entitlement the client will not serve. On a refusal
the client clears its features and token first, so `hasFeature()` answers
`false` before any file is touched. Then it deletes the cache. From then on
this client ignores the offline cache — `validate()` will not fall back to it
and `checkQuota()` returns `false` — until an online validation succeeds.

If the cache files cannot be removed, you still get the refusal.
`e.cacheCleanupError()` returns the `IOException` (it is also a suppressed
exception, so a logged stack trace shows it). Otherwise it is `null`.

`client.invalidateCache()` drops the licence the same way. If a file stays on
disk it throws `SawabonaException`, with the `IOException` as its cause. The
licence is dropped either way.

**When the allowance is used up.** The engine answers `429` with
`reason: "quota_exhausted"` and a `resets_at` date. That event can never be
counted: sent again it is refused again, and sent after the reset it would be
charged to the wrong period. So the SDK does not keep it:

- a live `trackUsage` throws `UsageQuotaExhaustedException` (a
  `SawabonaException`) with `reason()` and `resetsAt()`, and does not buffer
  the event;
- a buffered event refused this way during replay is removed from the buffer
  and never sent again. `client.takeDroppedUsage()` returns it as a
  `Client.DroppedUsage` (`eventType`, `units`, `idempotencyKey`, `reason`,
  `resetsAt`); each is returned once.

A `429` without a `reason` is the engine's request throttle. A buffered event
it refuses stays in the buffer and is retried later with the same key, as after
a network error.

## Trust and production

`validate()` also returns a **signed entitlement**: an Ed25519 envelope the SDK
verifies against a **trust anchor**, a public key compiled into your program
(the JDK's built-in EdDSA, no third-party dependency). This is the real
client-side integrity check, online **and on cache load** (a forged offline
cache is rejected). The `token` JWT is HS256 and can't be verified
client-side. Signed entitlements are required **everywhere by default**, not
only in production.

- **The hosted engine needs no pinning.** For a `serverUrl` whose host is
  `api.sawabona.dev` (any case, any port), the SDK trusts the hosted engine's
  key, which it carries as `Client.HOSTED_TRUST_ANCHORS` (the hosts are
  `Client.HOSTED_ENGINE_HOSTS`). It is built in rather than fetched because a
  licence's adversary is the machine's own user, who can install a certificate
  authority and answer in the engine's place: a key the program obtains at run
  time anchors nothing.
- **A self-hosted engine: pin its key.** For any other host nothing is built
  in, and `new Client(cfg)` throws `SawabonaException` for a client with no
  key, with a message that says how to fix it. Read the key once from
  `GET https://<engine>/api/v1/catalog/public-key`
  (`{"public_key_b64": "...", "kid": "..."}`) and embed it as a constant, as
  below. A key you pin for the hosted engine is added to the built-in one.

```java
Client.Config cfg = new Client.Config();
cfg.serverUrl   = "https://licence.example.com";   // your own engine
cfg.licenseKey  = "saw_...";
cfg.productSlug = "my-product";
cfg.trustedKeys = java.util.Map.of("ed25519-catalog-1", pubkeyB64); // pin current + next
Client client = new Client(cfg);
```

- **Verification is fail-closed.** A bad signature, an unknown `kid`, an
  expired entitlement, another product, machine, challenge or licence key,
  **or a response with no signed entitlement at all** (a downgrade attempt)
  throws `LicenseInvalidException`. The SDK never falls back to the unsigned
  body or to a cache it cannot verify. You can verify an envelope standalone
  with `Entitlement.verify(...)`.
- **Development opt-ins**, set in code, for a local engine that does not sign:
  `cfg.allowUnsignedFallback` accepts an unsigned online answer (TLS trust,
  and it lets a client with no trust anchor be built),
  `cfg.allowInsecureOfflineCache` serves an unsigned offline cache, and
  `cfg.allowInsecureHttp` accepts `http://` to a loopback address. **Each is
  refused when the client is built in production**, whatever the URL.
- **`SAWABONA_ENVIRONMENT` is the only variable the SDK reads** to learn where
  it runs: `production`, `prod` or `staging` (trimmed, any case) is production;
  unset or empty is not. `ENVIRONMENT` and `NODE_ENV` belong to your
  application and mean nothing to the SDK. `Client.isProductionEnvironment()`
  is the SDK's reading.

## Verifying an offline token (no network)

A machine with no network gets its licence as a file: the offline token the
engine issues to `POST /api/v1/licenses/{id}/offline-token` (the vendor's
operator) or `POST /api/v1/licenses/self/offline-token` (the holder, where
the plan allows). `OfflineToken.verifyOfflineToken` reads it with nothing but
the bytes, the pinned keys and the clock. It builds no `Client` and opens no
connection.

```java
import dev.sawabona.sdk.*;

// Pinned in the build: the vendor's registered key, or the engine's
// catalogue key (`GET /api/v1/catalog/public-key`). Pin the next one beside
// the current one before a rotation.
Entitlement.TrustedKeys keys = new Entitlement.TrustedKeys()
        .withKey("ed25519-catalog-1", pubkeyB64);
byte[] bytes = java.nio.file.Files.readAllBytes(path);
try {
    OfflineLicence licence = OfflineToken.verifyOfflineToken(
            bytes, keys, "my-product", java.time.Instant.now());
    System.out.println(licence.planSlug() + " until " + licence.expiresAt());
} catch (OfflineTokenRefused refused) {
    if (OfflineToken.EXPIRED.equals(refused.getReason())) { /* ask for a new file */ }
    else System.err.println(refused.getMessage());
}
```

The keys are passed in code. Never read them from a file or the environment
the holder controls, and never fetch them: a key the program obtains at run
time is no anchor on a machine its holder owns.

The checks run in this order, and the first failure is the refusal. Each
`getReason()` is a stable code, never reworded; `OfflineToken.REFUSALS` lists
them in this order:

| Check | `getReason()` when it fails |
|---|---|
| At most 64 KiB, UTF-8 JSON with no key written twice and no lone surrogate escape, the four envelope fields with their types, canonical padded base64, a 64-byte signature | `offline_token_unreadable` |
| `kid` is a pinned key | `offline_token_unknown_key` |
| The signature verifies over the decoded payload | `offline_token_signature_invalid` |
| `schema_version` 1 in the envelope and the payload, `token_type` `offline_license_token_v1` | `offline_token_unsupported` |
| The payload is JSON with no key written twice and no lone surrogate escape, every field present with its type, `issued_at` and `expires_at` as `YYYY-MM-DDTHH:MM:SSZ`, metadata an object of strings, quantity and max_activations whole numbers of at least 1 | `offline_token_unreadable` |
| `product_slug` is the product passed | `offline_token_wrong_product` |
| `now` is not more than 300 s (`OfflineToken.CLOCK_SKEW_SECONDS`) before `issued_at` | `offline_token_not_yet_valid` |
| `now` is before `expires_at` | `offline_token_expired` |

On success, the `OfflineLicence` record carries `kid`, `licenseId`,
`licenseKeyHash`, `tenantId`, `productSlug`, `planSlug`, `tier`, `issuedAt`
and `expiresAt` (`Instant`), and `scope`: `null` means the whole product, a
list names what of it the licence covers, in the vendor's words.
`metadata` is the vendor's own entries, a `Map<String, String>` that cannot be
modified and is empty when the token carries none. `quantity` is an `Integer`
of at least 1, how many of the licensed unit the token grants, or `null` when
it names none. `maxActivations` is an `Integer` of at least 1, how many
machines the licence may run on (the engine's "Max activations", payload field
`max_activations`), or `null` when the token states no ceiling, as tokens
issued before the field do.
`OfflineTokenRefused` is a `SawabonaException`.

The machine's clock is the only one an air-gapped site has, so a holder who
sets it back extends the token. The token itself is bound to no machine: a
product that honours `maxActivations` keeps its own count.

Every SDK checks itself against the same Known-Answer Test,
`sawabona/docs/security/offline_token_kat.json`, which the engine re-signs.
`make test-offline-token` runs it, read from the engine's checkout beside this
repository.

## Billing management (server-side)

`dev.sawabona.sdk.billing.BillingClient` lets **your own backend** run your
customers' billing page: show the subscription, change plan, cancel at the end
of the paid period, resume, and open the payment provider's billing portal.

> **Never in the browser, never in the shipped app.** Every billing call
> authenticates with an engine **API key**, and that key manages billing for
> every one of your tenants. Keep it in your server's secret store. `Client`
> above is what ships inside your application; it carries a licence key, which
> answers for one customer and cannot change anybody's subscription. Your app
> asks your backend, and your backend calls this.

`BillingClient` never touches the proof kernel, so a backend that uses only
billing needs no `libsawabona_proof_ffi`.

```java
import dev.sawabona.sdk.SawabonaException;
import dev.sawabona.sdk.billing.BillingClient;
import dev.sawabona.sdk.billing.BillingRefusedException;

BillingClient billing = new BillingClient(
        "https://api.sawabona.dev", System.getenv("SAWABONA_API_KEY")); // a server secret

try {
    BillingClient.Subscription sub = billing.subscription(tenantId, "stripe");
    if (sub.canceling()) System.out.println("ends " + sub.currentPeriodEnd());

    // Every call names the provider: there is no default.
    billing.cancel(tenantId, "stripe");   // stops renewal; access runs to period end
    billing.resume(tenantId, "stripe");   // undoes it while the period runs
    BillingClient.PlanChange pc = billing.changePlan(
            tenantId, "pro", BillingClient.BillingInterval.ANNUAL, "stripe");
    // pc.effective() is "immediately" or "at_renewal"

    String portal = billing.billingPortal(tenantId, "https://app.example.com/account", "stripe");
    if (portal == null) { /* no subscription to manage */ }
} catch (BillingRefusedException e) {
    // the engine's decision: e.status(), e.reason() (stable code, may be null), e.getMessage()
} catch (SawabonaException e) {
    // the engine was not reached (the IOException is the cause); worth retrying
}
```

| Method | Engine call |
|---|---|
| `paymentCapabilities(provider, tenant)` | `GET /api/v1/payment-capabilities` (`tenant` may be null) |
| `subscription(tenant, provider)` | `GET /api/v1/subscription` |
| `cancel(tenant, provider)` | `POST /api/v1/subscription/cancel` |
| `resume(tenant, provider)` | `POST /api/v1/subscription/resume` |
| `changePlan(tenant, planSlug, interval, provider)` | `POST /api/v1/subscription/plan` |
| `billingPortal(tenant, returnUrl, provider)` | `POST /api/v1/billing-portal` (`null` on 404) |

Any non-2xx answer throws `BillingRefusedException` (a `SawabonaException`)
with `status()`, `reason()` and `getMessage()`. A request that never completed
throws a plain `SawabonaException`, never a refusal. Times are `Instant`, null
when the engine sends none. The constructor refuses an empty key, a URL
carrying user information (`user@host`), and any URL that is not `https://`,
except `http://` to a loopback address for a local engine — and even that is
refused when `SAWABONA_ENVIRONMENT` is `production`, `prod` or `staging`. The optional `HttpClient` argument must not follow
redirects.
`make test-billing` runs the tests on their own.

## License

Apache-2.0.
