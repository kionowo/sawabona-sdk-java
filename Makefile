# Sawabona Java SDK — build + test against a kernel built from source.
#
# Two builds, on purpose:
#
#   mvn verify     (or `make package`) builds what is published: the jar with
#                  the prebuilt kernel of the sawabona-proof-ffi release inside
#                  it, fetched and checked against SHA256SUMS (pom.xml), and
#                  runs every suite below against that bundled kernel.
#   make test      builds the kernel from the engine checkout beside this
#                  repository (../sawabona) and runs the same suites against
#                  it, passing -Dsawabona.ffi.lib=<path>. This is how a kernel
#                  change is tested in the SDK before it is released.
#
# The proof binding uses the Foreign Function & Memory API, final from JDK 22.
# java.library.path is not consulted.

SAWABONA_FFI_DIR ?= ../sawabona
# The engine's own target directory: its dependencies are already compiled
# there, and /tmp is often a small tmpfs that a Rust build fills.
FFI_TARGET       ?= $(abspath $(SAWABONA_FFI_DIR))/target
FFI_LIBDIR       ?= $(FFI_TARGET)/release

JAVAC ?= javac
JAVA  ?= java
MVN   ?= mvn
BUILD := build
SRC   := $(shell find src -name '*.java')
JAVAC_FLAGS := --release 22
FFI_RUN := --enable-native-access=ALL-UNNAMED -Dsawabona.ffi.lib=$(FFI_LIBDIR)/libsawabona_proof_ffi.so

.PHONY: ffi build package test test-loader test-trust test-conformance test-entitlement test-offline-token test-plan-tier test-offline test-identity test-url test-transport test-proof-version test-docs test-spool test-revocation test-outage test-token test-billing clean

# The published build, with Maven: natives fetched and checked, every suite,
# the jar's own smoke test. Artefacts in target/.
package:
	$(MVN) -B verify

ffi:
	cd $(SAWABONA_FFI_DIR) && CARGO_TARGET_DIR=$(FFI_TARGET) cargo build --release -p sawabona-proof-ffi

build:
	mkdir -p $(BUILD)
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD) $(SRC) test/SawabonaTest.java

test: ffi build test-loader test-entitlement test-offline-token test-plan-tier test-offline test-identity test-trust test-url test-transport test-proof-version test-docs test-spool test-conformance test-revocation test-outage test-token test-billing
	$(JAVA) $(FFI_RUN) -cp $(BUILD) dev.sawabona.sdk.SawabonaTest

# Where the kernel is loaded from: -Dsawabona.ffi.lib first and alone, the
# bundled copy, the OS loader, and the refusal naming the platform. Here the
# property is set, so the kernel must come from it; `mvn verify` runs the same
# suite with the bundled copy.
test-loader: ffi
	mkdir -p $(BUILD)/loader
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/loader $(SRC) test/NativeLoaderTest.java
	$(JAVA) $(FFI_RUN) -cp $(BUILD)/loader dev.sawabona.sdk.NativeLoaderTest

# Signed-entitlement KAT — no native kernel needed (pure JDK EdDSA), so it runs
# standalone without building the FFI library.
test-entitlement:
	mkdir -p $(BUILD)/ent
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/ent \
	    src/dev/sawabona/sdk/Entitlement.java \
	    src/dev/sawabona/sdk/Json.java \
	    src/dev/sawabona/sdk/Cache.java \
	    src/dev/sawabona/sdk/Crypto.java \
	    src/dev/sawabona/sdk/LicenseInvalidException.java \
	    src/dev/sawabona/sdk/SawabonaException.java \
	    test/EntitlementKatTest.java
	$(JAVA) -cp $(BUILD)/ent dev.sawabona.sdk.EntitlementKatTest

# Offline licence token KAT — read from the engine's checkout beside this
# repository, the same file every SDK is held to. Standalone: pure JDK EdDSA,
# no native kernel, no client.
test-offline-token:
	mkdir -p $(BUILD)/offtok
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/offtok \
	    src/dev/sawabona/sdk/OfflineToken.java \
	    src/dev/sawabona/sdk/OfflineLicence.java \
	    src/dev/sawabona/sdk/OfflineTokenRefused.java \
	    src/dev/sawabona/sdk/Entitlement.java \
	    src/dev/sawabona/sdk/Json.java \
	    src/dev/sawabona/sdk/Cache.java \
	    src/dev/sawabona/sdk/Crypto.java \
	    src/dev/sawabona/sdk/LicenseInvalidException.java \
	    src/dev/sawabona/sdk/SawabonaException.java \
	    test/OfflineTokenKatTest.java
	$(JAVA) -cp $(BUILD)/offtok dev.sawabona.sdk.OfflineTokenKatTest

# plan/tier separation — the plan SLUG and the commercial LEVEL must stay two
# independent fields on every resolution path. Standalone (no native kernel).
test-plan-tier:
	mkdir -p $(BUILD)/pt
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/pt $(SRC) test/PlanTierSeparationTest.java
	$(JAVA) -cp $(BUILD)/pt dev.sawabona.sdk.PlanTierSeparationTest

# Offline usage buffer (replay, interleaving, legacy entries, inter-process
# lock) and challenge-stage refusals. Standalone: no native kernel is needed,
# neither path computes a proof.
test-offline:
	mkdir -p $(BUILD)/off
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/off $(SRC) \
	    test/UsageReplayTest.java test/QuotaRefusalTest.java test/CacheLockTest.java test/CacheLockProcess.java \
	    test/ChallengeRefusalTest.java test/SawabonaTest.java test/SignedEnvelopes.java
	$(JAVA) -cp $(BUILD)/off dev.sawabona.sdk.UsageReplayTest
	$(JAVA) -cp $(BUILD)/off dev.sawabona.sdk.QuotaRefusalTest
	$(JAVA) -cp $(BUILD)/off dev.sawabona.sdk.CacheLockTest
	$(JAVA) -cp $(BUILD)/off dev.sawabona.sdk.ChallengeRefusalTest

# An entitlement must be OURS and the quota must be the SIGNED one. Mints its
# own Ed25519 envelopes, so it can ask what happens when
# a claim is perfectly signed and still not ours. Standalone: no native kernel.
test-identity:
	mkdir -p $(BUILD)/id
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/id $(SRC) \
	    test/SignedEnvelopes.java test/IdentityBindingTest.java
	$(JAVA) -cp $(BUILD)/id dev.sawabona.sdk.IdentityBindingTest

# The hosted engine's key is built in, for api.sawabona.dev only; a
# client with no trust anchor is refused everywhere; every development opt-in
# is refused in production; and SAWABONA_ENVIRONMENT is the only variable read.
# Standalone: nothing reaches an engine.
test-trust:
	mkdir -p $(BUILD)/trust
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/trust $(SRC) \
	    test/SignedEnvelopes.java test/TrustAnchorTest.java
	$(JAVA) -cp $(BUILD)/trust dev.sawabona.sdk.TrustAnchorTest

# The licence key travels in the request body, so the server URL has to be one
# TLS protects. https only, with a named, loopback-only, non-production opt-in
# for a local engine. Standalone: nothing here makes a request.
test-url:
	mkdir -p $(BUILD)/url
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/url $(SRC) test/ServerUrlTest.java
	$(JAVA) -cp $(BUILD)/url dev.sawabona.sdk.ServerUrlTest

# The development loopback mode must ignore a system proxy: `allowInsecureHttp`
# says "this machine only" and a proxy undoes it, so the licence key would leave
# for whatever host the proxy runs on. Standalone: nothing reaches an engine.
test-transport:
	mkdir -p $(BUILD)/transport
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/transport $(SRC) \
	    test/TransportGuardTest.java test/SawabonaTest.java test/SignedEnvelopes.java
	$(JAVA) -cp $(BUILD)/transport dev.sawabona.sdk.TransportGuardTest

# A protocol upgrade must not read as a revoked licence. The challenge's
# proof_version is read before any proof, and a version this build cannot answer
# is a plain SawabonaException — retryable, cache untouched. Standalone: no
# case needs the kernel to compute, though the version-1 cases reach the point
# where it is loaded (hence the native-access flag).
test-proof-version:
	mkdir -p $(BUILD)/pv
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/pv $(SRC) test/ProofVersionTest.java
	$(JAVA) --enable-native-access=ALL-UNNAMED -cp $(BUILD)/pv dev.sawabona.sdk.ProofVersionTest

# The README's first example must compile and construct.
test-docs:
	mkdir -p $(BUILD)/docs
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/docs $(SRC) test/QuickStartDocTest.java
	$(JAVA) -cp $(BUILD)/docs dev.sawabona.sdk.QuickStartDocTest

# The shared conformance vectors, read from the engine's checkout beside this
# repository. Starts from a real online validation, so it needs the native kernel.
test-conformance: ffi
	mkdir -p $(BUILD)/conformance
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/conformance $(SRC) test/SawabonaTest.java test/SignedEnvelopes.java test/ConformanceTest.java
	$(JAVA) $(FFI_RUN) -cp $(BUILD)/conformance dev.sawabona.sdk.ConformanceTest

# A refusal drops the licence from memory before touching the disk, keeps the
# refused cache out of every later offline read until an online validation
# succeeds, and reports a cleanup failure beside the refusal, never instead of
# it. Starts from a real online validation, so it needs the native kernel.
test-revocation: ffi
	mkdir -p $(BUILD)/revocation
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/revocation $(SRC) \
	    test/SawabonaTest.java test/SignedEnvelopes.java test/RevocationTest.java
	$(JAVA) $(FFI_RUN) -cp $(BUILD)/revocation dev.sawabona.sdk.RevocationTest

# An outage that leaves nothing to serve drops the features too, keeps the
# buffered usage, and keeps new usage locally until a validation succeeds
# Starts from a real online validation: needs the native kernel.
test-outage: ffi
	mkdir -p $(BUILD)/outage
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/outage $(SRC) \
	    test/SawabonaTest.java test/SignedEnvelopes.java test/RevocationTest.java test/OutageTest.java
	$(JAVA) $(FFI_RUN) -cp $(BUILD)/outage dev.sawabona.sdk.OutageTest

# Usage is authenticated with the token the validation returned, held in
# memory, not re-read from a token file that may be unwritable or gone.
test-token: ffi
	mkdir -p $(BUILD)/token
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/token $(SRC) \
	    test/SawabonaTest.java test/SignedEnvelopes.java test/RevocationTest.java test/OutageTest.java \
	    test/TokenInMemoryTest.java
	$(JAVA) $(FFI_RUN) -cp $(BUILD)/token dev.sawabona.sdk.TokenInMemoryTest

# Offline usage must be recorded before it is called recorded. The buffer has
# its own file: a usage event happens before anything has validated, so its home
# cannot be the validation's home.
test-spool:
	mkdir -p $(BUILD)/spool
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/spool $(SRC) test/SpoolDurabilityTest.java
	$(JAVA) -cp $(BUILD)/spool dev.sawabona.sdk.SpoolDurabilityTest

# The server-side billing client: every engine call against a local stand-in,
# its refusals, the 404 portal, and the guards that keep the API key off any
# URL that would not protect it. Standalone: billing never touches the kernel.
test-billing:
	mkdir -p $(BUILD)/billing
	$(JAVAC) $(JAVAC_FLAGS) -d $(BUILD)/billing $(SRC) test/BillingClientTest.java
	$(JAVA) -cp $(BUILD)/billing dev.sawabona.sdk.billing.BillingClientTest

clean:
	rm -rf $(BUILD) target
