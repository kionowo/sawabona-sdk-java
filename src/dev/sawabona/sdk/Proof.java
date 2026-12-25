package dev.sawabona.sdk;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

/**
 * Binds the shared sawabona-proof kernel through its C ABI
 * (libsawabona_proof_ffi) using the Foreign Function &amp; Memory API. The proof
 * is byte-identical to every other SDK because it is the same kernel code.
 *
 * The native library is found by {@link NativeLoader}: the file named by
 * {@code -Dsawabona.ffi.lib=<path>} when that property is set, otherwise the
 * copy the jar carries for this platform, otherwise the OS loader by the mapped
 * name. {@code java.library.path} is not consulted.
 *
 * <p>The kernel is opened once, by this class's static initialiser; the JVM's
 * class initialisation makes that load single and thread-safe.
 */
final class Proof {

    /**
     * The proof-protocol vocabulary, in a holder that loads NOTHING.
     *
     * <p>It sits apart from {@link Proof} on purpose: {@code Proof}'s own static
     * initialiser dlopens the kernel, so asking {@code Proof} whether it speaks
     * a version would require the native library to be present before the
     * client can decide it is simply too old — and the answer does not depend on
     * the library at all.
     */
    static final class Versions {
        /** The only proof version that has ever shipped. */
        static final int CURRENT = 1;

        /** Whether this build can answer a challenge advertising {@code version}. */
        static boolean supports(int version) { return version == CURRENT; }

        private Versions() {}
    }

    static final int PROOF_VERSION = Versions.CURRENT;

    private static final Linker LINKER = Linker.nativeLinker();
    // An UnsatisfiedLinkError from here propagates as is (an Error is not
    // wrapped in ExceptionInInitializerError), with a message naming the
    // platform and what was tried.
    private static final NativeLoader.Loaded LOADED = NativeLoader.load();
    private static final SymbolLookup LIB = LOADED.lookup();

    // The descriptor must match sawabona-proof-ffi/include/sawabona_proof.h
    // exactly. FFM checks nothing against the library: a descriptor with one
    // argument too many pushes every later argument into the wrong slot. When
    // `target_set` — number 7 of 11 — was removed, this passed `require_gpv`
    // (an int) where the callee expected `out_proof` (a char **) and the callee
    // wrote a pointer to address 0 or 1.
    //
    // `orElseThrow` on the `_v2` name is what makes that a startup failure now:
    // a stale generation is simply not in the library, so the lookup fails
    // before anything runs.
    private static final MethodHandle COMPUTE_PROOF = LINKER.downcallHandle(
            LIB.find("sawabona_compute_proof_v2").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
                    ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_BYTE,
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));

    /** ABI generation of the linked library; a diagnostic, not the guard. */
    private static final MethodHandle ABI_VERSION = LINKER.downcallHandle(
            LIB.find("sawabona_abi_version").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_INT));

    private static final MethodHandle STRING_FREE = LINKER.downcallHandle(
            LIB.find("sawabona_string_free").orElseThrow(),
            FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

    private Proof() {}

    /** Result of a proof computation; {@code gpv} is null when not required. */
    record Result(String proof, String gpv) {}

    /** Where the loaded kernel came from; a diagnostic. */
    static NativeLoader.Source source() { return LOADED.source(); }

    /** The path (or, from the OS loader, the name) the kernel was opened from; a diagnostic. */
    static String location() { return LOADED.location(); }

    /** The ABI generation the loaded library reports. */
    static int abiVersion() {
        try {
            return (int) ABI_VERSION.invoke();
        } catch (Throwable t) {
            throw new SawabonaException("could not read the kernel ABI version", t);
        }
    }

    // No targetSet: the figure family is derived from the bootstrap secret
    // inside the kernel, on both sides — nothing announces it.
    //
    // proofVersion is the version the CHALLENGE advertised, forwarded to the
    // kernel the way the C and Python SDKs forward it. It was pinned to
    // PROOF_VERSION here and the advertised value ignored entirely, so the day
    // the engine advertises a second version this client would answer in the
    // first one and read the engine's refusal as "this licence is invalid" —
    // turning a protocol upgrade into a revocation. Callers check
    // supportsVersion first and never reach the kernel with a version it cannot
    // compute.
    static Result compute(String licenseKey, String deviceHash, String challengeId, long seed,
                          String opsJson, int proofVersion, boolean requireGpv) {
        if (!Versions.supports(proofVersion)) {
            throw new SawabonaException("unsupported proof protocol version " + proofVersion
                    + "; upgrade the Sawabona SDK");
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment lk = arena.allocateFrom(licenseKey);
            MemorySegment dh = arena.allocateFrom(deviceHash);
            MemorySegment ci = arena.allocateFrom(challengeId);
            MemorySegment ops = arena.allocateFrom(opsJson);
            MemorySegment outProof = arena.allocate(ValueLayout.ADDRESS);
            MemorySegment outGpv = arena.allocate(ValueLayout.ADDRESS);
            MemorySegment outErr = arena.allocate(ValueLayout.ADDRESS);

            int rc = (int) COMPUTE_PROOF.invoke(lk, dh, ci, seed, ops, (byte) proofVersion,
                    requireGpv ? 1 : 0, outProof, outGpv, outErr);

            String proof = takeString(outProof.get(ValueLayout.ADDRESS, 0));
            String gpv = takeString(outGpv.get(ValueLayout.ADDRESS, 0));
            String err = takeString(outErr.get(ValueLayout.ADDRESS, 0));

            if (rc != 0) {
                throw new SawabonaException(err != null ? err : "proof computation failed (" + rc + ")");
            }
            return new Result(proof, gpv);
        } catch (SawabonaException e) {
            throw e;
        } catch (Throwable t) {
            throw new SawabonaException("FFI call failed: " + t.getMessage());
        }
    }

    /** Copy a kernel-owned C string into a Java String and free it; null-safe. */
    private static String takeString(MemorySegment ptr) {
        if (ptr == null || ptr.address() == 0) return null;
        String s = ptr.reinterpret(Long.MAX_VALUE).getString(0);
        try { STRING_FREE.invoke(ptr); } catch (Throwable ignore) { /* best effort */ }
        return s;
    }
}
