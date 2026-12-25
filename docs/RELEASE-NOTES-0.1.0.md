# sawabona-sdk 0.1.0

The first release of the Sawabona Java SDK on Maven Central.

```xml
<dependency>
  <groupId>dev.sawabona</groupId>
  <artifactId>sawabona-sdk</artifactId>
  <version>0.1.0</version>
</dependency>
```

Gradle: `implementation("dev.sawabona:sawabona-sdk:0.1.0")`.

## What it does

- **Validate a licence** against a Sawabona engine over HTTPS (`Client`,
  `Client.Config`): the challenge, the geometric proof, then `validate()`,
  retried with backoff. The proof is computed by the `sawabona-proof` kernel,
  the same Rust code the engine uses, through its C ABI and the Foreign
  Function & Memory API.
- **Verify the signed entitlement** (Ed25519, the JDK's own EdDSA), everywhere
  and by default. The hosted engine's key (`api.sawabona.dev`,
  `ed25519-catalog-1`) is built in; a self-hosted engine's key is pinned in
  your build (`cfg.trustedKeys`), and a client with no trust anchor is refused
  when it is built. An entitlement that does not verify, or one issued for
  another product, machine, challenge or licence key, is refused, and a
  response with no entitlement at all is refused too. The development opt-ins
  (`allowUnsignedFallback`, `allowInsecureOfflineCache`, `allowInsecureHttp`)
  are refused when `SAWABONA_ENVIRONMENT` is `production`, `prod` or
  `staging`, the only variable the SDK reads for this.
- **Work through an outage**: the last validation is cached, one HMAC-sealed
  file per licence, and served within the offline grace window only while its
  entitlement verifies again. Usage tracked offline is kept on disk and
  replayed under its original idempotency key; several processes can share one
  cache directory.
- **Track usage** (`trackUsage`) and pre-check a signed limit (`checkQuota`).
  An allowance used up (`429` `quota_exhausted`) throws
  `UsageQuotaExhaustedException` and the event is not kept; buffered events
  refused that way are returned by `takeDroppedUsage()`.
- **Read an offline licence token with no network**
  (`OfflineToken.verifyOfflineToken`): eight checks in a fixed order, each
  refusal an `OfflineTokenRefused` with a stable `getReason()` code, the
  payload returned as `OfflineLicence`, including `scope`, `metadata`,
  `quantity` and `maxActivations`.
- **Verify an entitlement without a client** (`Entitlement.verify`,
  `Entitlement.TrustedKeys`).
- **Manage subscriptions from your server**
  (`dev.sawabona.sdk.billing.BillingClient`): read, change plan, cancel at
  period end, resume, payment capabilities and the provider's billing portal;
  a refusal is `BillingRefusedException`. Billing never loads the kernel.

The SDK checks itself against the engine's shared conformance vectors and its
offline-token Known-Answer Test, like every Sawabona SDK.

## Platforms

JDK 22 or later, on the class path or the module path (automatic module name
`dev.sawabona.sdk`). Grant native access with
`--enable-native-access=ALL-UNNAMED` (class path) or
`--enable-native-access=dev.sawabona.sdk` (module path); without it the JDK
prints a warning when the kernel is loaded.

The jar carries the kernel of
[`sawabona-proof-ffi` 0.1.0](https://github.com/kionowo/sawabona/releases/tag/sawabona-proof-ffi-v0.1.0),
unchanged, for:

| Platform | Oldest system |
|---|---|
| Linux x86_64 and arm64 | glibc 2.28; not musl (Alpine) |
| macOS x86_64 | macOS 10.12 |
| macOS arm64 | macOS 11.0 |
| Windows x86_64 | Windows 10 |

The kernel is loaded from `-Dsawabona.ffi.lib=<path>` when that is set,
otherwise from the jar (copied to a new private temporary directory, under
`-Dsawabona.ffi.tmpdir` or `java.io.tmpdir`, deleted at exit except on
Windows), otherwise through the OS loader. On another platform, build the
kernel from the `sawabona` repository and pass `-Dsawabona.ffi.lib`.

## Requirements

None beyond the JDK: no third-party dependency.

## Licence

Apache-2.0. The embedded `sawabona-proof` kernel is Apache-2.0 too; its NOTICE
is reproduced in the jar's `META-INF/NOTICE`.
