package dev.sawabona.sdk;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.SymbolLookup;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Locale;

/**
 * Finds and opens the native proof kernel ({@code libsawabona_proof_ffi}).
 *
 * <p>Three places, in this order, and the first that answers wins:
 * <ol>
 *   <li>{@code -Dsawabona.ffi.lib=<path>}: that file and nothing else. A path
 *       that does not load is an error; it never falls through to the copy in
 *       the jar, because whoever set it meant that library.</li>
 *   <li>The copy the jar carries for this platform, under
 *       {@code /native/<os>-<arch>/}. It is copied to a new private directory
 *       (a fresh random name, mode 0700 where the file system has POSIX
 *       permissions) and opened from there. The directory is under
 *       {@code -Dsawabona.ffi.tmpdir} when set, otherwise {@code java.io.tmpdir},
 *       and both it and the file are deleted when the JVM exits normally.
 *       Windows cannot delete a DLL that is still loaded, so there the copy
 *       outlives the process.</li>
 *   <li>The OS loader, by the mapped name ({@code LD_LIBRARY_PATH} on Linux,
 *       {@code DYLD_LIBRARY_PATH} on macOS, {@code PATH} on Windows).
 *       {@code java.library.path} is not consulted: FFM opens libraries with
 *       the OS loader.</li>
 * </ol>
 *
 * <p>Nothing here caches: {@link Proof}'s static initialiser calls
 * {@link #load()} once, and the JVM's class initialisation is what makes that
 * load happen once and safely across threads.
 */
final class NativeLoader {

    /** System property naming an explicit library file. */
    static final String LIB_PROPERTY = "sawabona.ffi.lib";
    /** System property naming the directory the bundled copy is extracted under. */
    static final String TMPDIR_PROPERTY = "sawabona.ffi.tmpdir";
    /** The base name every loader resolves ({@code System.mapLibraryName}). */
    static final String BASE_NAME = "sawabona_proof_ffi";

    /** The platforms the jar carries a kernel for, as {@code <os>-<arch>}. */
    static final List<String> BUNDLED_PLATFORMS = List.of(
            "linux-x86_64", "linux-aarch64", "macos-x86_64", "macos-aarch64", "windows-x86_64");

    /** Where the library that was opened came from. */
    enum Source { PROPERTY, BUNDLED, SYSTEM }

    /** An opened kernel and where it was found ({@code location} is a path or a loader name). */
    record Loaded(SymbolLookup lookup, Source source, String location) {}

    private NativeLoader() {}

    /** Open the kernel for this JVM, from the system properties. */
    static Loaded load() {
        return load(System.getProperty(LIB_PROPERTY),
                System.getProperty("os.name", ""), System.getProperty("os.arch", ""),
                System.mapLibraryName(BASE_NAME), Arena.global());
    }

    /**
     * Open the kernel. Every input is a parameter so the order of the three
     * places, and the message when none answers, can be tested on any machine.
     *
     * @param explicit   the {@code sawabona.ffi.lib} value, or null
     * @param osName     {@code os.name}
     * @param osArch     {@code os.arch}
     * @param systemName the name handed to the OS loader last
     * @throws UnsatisfiedLinkError when no place yields a library; the message
     *         names the platform and what was tried
     */
    static Loaded load(String explicit, String osName, String osArch, String systemName, Arena arena) {
        if (explicit != null) {
            try {
                return new Loaded(SymbolLookup.libraryLookup(explicit, arena), Source.PROPERTY, explicit);
            } catch (IllegalArgumentException e) {
                throw linkError("could not load the Sawabona proof kernel from -D" + LIB_PROPERTY + "="
                        + explicit + " (" + e.getMessage() + ")", e);
            }
        }

        String platform = platform(osName, osArch);
        Throwable bundledFailure = null;
        if (platform != null) {
            String resource = resourcePath(platform);
            try (InputStream in = NativeLoader.class.getResourceAsStream(resource)) {
                if (in != null) {
                    Path lib = extract(in, fileName(platform), extractionParent());
                    try {
                        return new Loaded(SymbolLookup.libraryLookup(lib, arena), Source.BUNDLED, lib.toString());
                    } catch (IllegalArgumentException e) {
                        bundledFailure = e;
                    }
                }
            } catch (IOException e) {
                bundledFailure = e;
            }
        }

        try {
            return new Loaded(SymbolLookup.libraryLookup(systemName, arena), Source.SYSTEM, systemName);
        } catch (IllegalArgumentException systemFailure) {
            UnsatisfiedLinkError err = linkError(noLibraryMessage(platform, osName, osArch, systemName,
                    bundledFailure), systemFailure);
            if (bundledFailure != null) err.addSuppressed(bundledFailure);
            throw err;
        }
    }

    /**
     * The jar's name for this OS and architecture, {@code <os>-<arch>}, or null
     * for an OS or architecture it has no name for. A name is not a promise of
     * a bundled library: see {@link #BUNDLED_PLATFORMS}.
     */
    static String platform(String osName, String osArch) {
        String os = osName == null ? "" : osName.toLowerCase(Locale.ROOT);
        String arch = osArch == null ? "" : osArch.toLowerCase(Locale.ROOT);
        String o;
        if (os.startsWith("linux")) o = "linux";
        else if (os.startsWith("mac") || os.startsWith("darwin")) o = "macos";
        else if (os.startsWith("windows")) o = "windows";
        else return null;
        String a = switch (arch) {
            case "amd64", "x86_64", "x86-64", "x64" -> "x86_64";
            case "aarch64", "arm64" -> "aarch64";
            default -> null;
        };
        return a == null ? null : o + "-" + a;
    }

    /** The library's file name on {@code platform}'s OS. */
    static String fileName(String platform) {
        if (platform.startsWith("windows-")) return BASE_NAME + ".dll";
        if (platform.startsWith("macos-")) return "lib" + BASE_NAME + ".dylib";
        return "lib" + BASE_NAME + ".so";
    }

    /** Where the jar carries {@code platform}'s library. */
    static String resourcePath(String platform) {
        return "/native/" + platform + "/" + fileName(platform);
    }

    private static Path extractionParent() {
        String dir = System.getProperty(TMPDIR_PROPERTY);
        return Path.of(dir != null && !dir.isEmpty() ? dir : System.getProperty("java.io.tmpdir"));
    }

    /**
     * Copy {@code in} to {@code <parent>/sawabona-ffi-<random>/<fileName>}, in
     * a directory created for this call alone: 0700 where POSIX permissions
     * exist (set when the directory is created, so there is no moment it is
     * open to others), and the file opened with CREATE_NEW so nothing already
     * there is ever written through. Both are registered for deletion at exit.
     */
    static Path extract(InputStream in, String fileName, Path parent) throws IOException {
        boolean posix = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
        Path dir = posix
                ? Files.createTempDirectory(parent, "sawabona-ffi-",
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
                : Files.createTempDirectory(parent, "sawabona-ffi-");
        // deleteOnExit runs in reverse order of registration: the file, then the directory.
        dir.toFile().deleteOnExit();
        Path lib = dir.resolve(fileName);
        lib.toFile().deleteOnExit();
        try (OutputStream out = Files.newOutputStream(lib, StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE)) {
            in.transferTo(out);
        }
        if (posix) Files.setPosixFilePermissions(lib, PosixFilePermissions.fromString("r-x------"));
        return lib;
    }

    private static String noLibraryMessage(String platform, String osName, String osArch,
                                           String systemName, Throwable bundledFailure) {
        String where = "os.name=" + osName + ", os.arch=" + osArch;
        StringBuilder m = new StringBuilder("the Sawabona proof kernel could not be loaded on this platform (")
                .append(where).append("). ");
        if (platform == null || !BUNDLED_PLATFORMS.contains(platform)) {
            m.append("This SDK carries the kernel for ").append(String.join(", ", BUNDLED_PLATFORMS))
                    .append(", not for ").append(platform != null ? platform : where).append(". ");
        } else if (bundledFailure != null) {
            m.append("The copy this jar carries for ").append(platform).append(" did not load (")
                    .append(bundledFailure.getMessage()).append(")");
            if (platform.startsWith("linux-")) m.append("; it needs glibc 2.28 or later (not musl)");
            m.append(". ");
        } else {
            m.append("This build of the SDK carries no kernel for ").append(platform)
                    .append(" (no ").append(resourcePath(platform)).append(" on the class path). ");
        }
        m.append("The OS loader found no ").append(systemName)
                .append(" either. Build libsawabona_proof_ffi for this platform, or take it from a ")
                .append("sawabona-proof-ffi release, and pass -D").append(LIB_PROPERTY)
                .append("=<path to the library>.");
        return m.toString();
    }

    private static UnsatisfiedLinkError linkError(String message, Throwable cause) {
        UnsatisfiedLinkError e = new UnsatisfiedLinkError(message);
        e.initCause(cause);
        return e;
    }
}
