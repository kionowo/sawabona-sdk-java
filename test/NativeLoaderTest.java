package dev.sawabona.sdk;

import java.io.ByteArrayInputStream;
import java.lang.foreign.Arena;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;

/**
 * Where the proof kernel is loaded from, and in what order:
 * {@code -Dsawabona.ffi.lib} first and alone, then the copy the jar carries
 * (extracted to a fresh private directory), then the OS loader; and a refusal
 * that names the platform when none of them answers.
 *
 * <p>Run with {@code -Dsawabona.test.expectBundled=true} when the class path
 * carries the natives (the Maven build): the kernel must then come from the
 * bundled copy. Without it (the Makefile, which passes -Dsawabona.ffi.lib) the
 * kernel must come from the property.
 */
public class NativeLoaderTest {
    static int fails = 0;
    static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    static final String PROBE = "__native_loader_probe__";

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && PROBE.equals(args[0])) {
            // Child: load the kernel and report where it came from.
            try {
                System.out.println("source=" + Proof.source() + " abi=" + Proof.abiVersion());
                System.exit(0);
            } catch (Throwable t) {
                System.out.println("error=" + t);
                System.exit(4);
            }
        }

        platforms();
        extraction();
        refusals();
        loading();

        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("NativeLoaderTest: all checks passed");
    }

    static void platforms() {
        check("linux-x86_64".equals(NativeLoader.platform("Linux", "amd64")), "Linux amd64 is linux-x86_64");
        check("linux-aarch64".equals(NativeLoader.platform("Linux", "aarch64")), "Linux aarch64 is linux-aarch64");
        check("macos-x86_64".equals(NativeLoader.platform("Mac OS X", "x86_64")), "Mac OS X x86_64 is macos-x86_64");
        check("macos-aarch64".equals(NativeLoader.platform("Mac OS X", "aarch64")), "Mac OS X aarch64 is macos-aarch64");
        check("windows-x86_64".equals(NativeLoader.platform("Windows 11", "amd64")), "Windows 11 amd64 is windows-x86_64");
        check("windows-x86_64".equals(NativeLoader.platform("Windows Server 2022", "AMD64")), "case does not matter");
        check("windows-aarch64".equals(NativeLoader.platform("Windows 11", "aarch64")), "Windows on Arm has a name");
        check(!NativeLoader.BUNDLED_PLATFORMS.contains("windows-aarch64"), "... but no bundled kernel");
        check(NativeLoader.platform("FreeBSD", "amd64") == null, "FreeBSD has no name");
        check(NativeLoader.platform("Linux", "s390x") == null, "s390x has no name");
        check(NativeLoader.platform("Linux", "x86") == null, "32-bit x86 has no name");

        check("/native/linux-x86_64/libsawabona_proof_ffi.so".equals(NativeLoader.resourcePath("linux-x86_64")),
                "Linux resource path");
        check("/native/macos-aarch64/libsawabona_proof_ffi.dylib".equals(NativeLoader.resourcePath("macos-aarch64")),
                "macOS resource path");
        check("/native/windows-x86_64/sawabona_proof_ffi.dll".equals(NativeLoader.resourcePath("windows-x86_64")),
                "Windows resource path");
        // The jar's names are the ones the JDK maps the base name to on each OS.
        String here = NativeLoader.platform(System.getProperty("os.name"), System.getProperty("os.arch"));
        if (here != null) {
            check(NativeLoader.fileName(here).equals(System.mapLibraryName(NativeLoader.BASE_NAME)),
                    "the bundled file name is System.mapLibraryName's on this OS");
        }
    }

    static void extraction() throws Exception {
        Path parent = Files.createTempDirectory("sawabona-loader-test-");
        byte[] payload = "not a library".getBytes(StandardCharsets.UTF_8);
        Path a = NativeLoader.extract(new ByteArrayInputStream(payload), "libx.so", parent);
        Path b = NativeLoader.extract(new ByteArrayInputStream(payload), "libx.so", parent);
        check(!a.getParent().equals(b.getParent()), "every extraction gets its own directory");
        check(a.getParent().getParent().equals(parent), "extracted under the given parent");
        check(a.getParent().getFileName().toString().startsWith("sawabona-ffi-"), "directory named sawabona-ffi-*");
        check(a.getFileName().toString().equals("libx.so"), "the library keeps its file name");
        check(java.util.Arrays.equals(Files.readAllBytes(a), payload), "the bytes are copied exactly");
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            String dirMode = PosixFilePermissions.toString(Files.getPosixFilePermissions(a.getParent()));
            String fileMode = PosixFilePermissions.toString(Files.getPosixFilePermissions(a));
            check("rwx------".equals(dirMode), "directory is 0700 (" + dirMode + ")");
            check("r-x------".equals(fileMode), "library is 0500 (" + fileMode + ")");
        }
    }

    static void refusals() {
        String missing = "sawabona_no_such_library_for_tests";
        // An explicit path that does not load is an error, never a fall-through.
        try {
            NativeLoader.load("/nonexistent/libsawabona_proof_ffi.so", "Linux", "amd64", missing, Arena.ofAuto());
            check(false, "a bad -Dsawabona.ffi.lib is refused");
        } catch (UnsatisfiedLinkError e) {
            check(e.getMessage().contains("-Dsawabona.ffi.lib=/nonexistent/libsawabona_proof_ffi.so"),
                    "a bad -Dsawabona.ffi.lib is refused, naming the path");
        }
        // An unsupported platform: the message names it and lists what is carried.
        try {
            NativeLoader.load(null, "FreeBSD", "amd64", missing, Arena.ofAuto());
            check(false, "FreeBSD is refused");
        } catch (UnsatisfiedLinkError e) {
            String m = e.getMessage();
            check(m.contains("os.name=FreeBSD") && m.contains("os.arch=amd64"), "the refusal names the platform");
            check(m.contains("linux-x86_64") && m.contains("windows-x86_64"), "the refusal lists the bundled platforms");
            check(m.contains("-Dsawabona.ffi.lib="), "the refusal says how to supply a library");
        }
        try {
            NativeLoader.load(null, "Windows 11", "aarch64", missing, Arena.ofAuto());
            check(false, "Windows on Arm is refused");
        } catch (UnsatisfiedLinkError e) {
            check(e.getMessage().contains("not for windows-aarch64"), "the refusal names windows-aarch64");
        }
    }

    static void loading() throws Exception {
        boolean expectBundled = Boolean.getBoolean("sawabona.test.expectBundled");
        String explicit = System.getProperty(NativeLoader.LIB_PROPERTY);
        String here = NativeLoader.platform(System.getProperty("os.name"), System.getProperty("os.arch"));

        // In this JVM.
        int abi = Proof.abiVersion();
        check(abi == 2, "the loaded kernel reports ABI 2 (" + abi + ")");
        if (explicit != null) {
            check(Proof.source() == NativeLoader.Source.PROPERTY, "-Dsawabona.ffi.lib is honoured first");
        } else if (expectBundled) {
            check(Proof.source() == NativeLoader.Source.BUNDLED,
                    "with no -D, the bundled kernel is loaded (" + Proof.source() + " " + Proof.location() + ")");
            Path lib = Path.of(Proof.location());
            check(lib.getParent().getFileName().toString().startsWith("sawabona-ffi-"),
                    "from a private sawabona-ffi-* directory");
        }

        if (!expectBundled || here == null) return;
        check(NativeLoader.class.getResource(NativeLoader.resourcePath(here)) != null,
                "the class path carries " + NativeLoader.resourcePath(here));

        // Child JVMs, so that each load is a first load.
        String extracted = Proof.source() == NativeLoader.Source.BUNDLED ? Proof.location() : null;
        String noProp = probe(null);
        check(noProp.startsWith("source=BUNDLED abi=2"), "a child with no -D loads the bundled kernel (" + noProp + ")");
        if (extracted != null) {
            String withProp = probe(extracted);
            check(withProp.startsWith("source=PROPERTY abi=2"),
                    "a child with -D loads that file even though the jar carries one (" + withProp + ")");
        }
        String bad = probe(Path.of(System.getProperty("java.io.tmpdir"), "no-such-dir", "libnothing.so").toString());
        check(bad.startsWith("error=java.lang.UnsatisfiedLinkError") && bad.contains("sawabona.ffi.lib"),
                "a child with a bad -D fails, naming the property (" + bad + ")");
    }

    static String probe(String libProperty) throws Exception {
        List<String> cmd = new ArrayList<>();
        cmd.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
        cmd.add("--enable-native-access=ALL-UNNAMED");
        if (libProperty != null) cmd.add("-D" + NativeLoader.LIB_PROPERTY + "=" + libProperty);
        cmd.add("-cp");
        cmd.add(System.getProperty("java.class.path"));
        cmd.add(NativeLoaderTest.class.getName());
        cmd.add(PROBE);
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        p.waitFor();
        for (String line : out.split("\\R")) {
            if (line.startsWith("source=") || line.startsWith("error=")) return line;
        }
        return "no answer: " + out.strip();
    }
}
