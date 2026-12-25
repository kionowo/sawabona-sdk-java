package dev.sawabona.sdk;

import java.util.Base64;

/**
 * Consumer smoke test for the built jar: loads the proof kernel the jar
 * carries, with no {@code -Dsawabona.ffi.lib}, and checks it against the
 * known-answer vector every Sawabona SDK pins.
 *
 * <pre>
 * javac -cp sawabona-sdk-X.jar -d smoke test/JarSmoke.java
 * java -cp sawabona-sdk-X.jar:smoke dev.sawabona.sdk.JarSmoke [expected-platform]
 * </pre>
 *
 * It sits in the SDK's package to reach the package-private kernel binding;
 * on the class path that is one runtime package as long as both are loaded by
 * the application class loader. Prints {@code location=<path>} so the caller
 * can check the extracted copy is gone once the JVM has exited.
 */
public final class JarSmoke {
    static final String EXPECTED_KAT_GPV_HEX =
            "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e";

    public static void main(String[] args) {
        int fails = 0;
        String expected = args.length > 0 ? args[0] : null;
        String here = NativeLoader.platform(System.getProperty("os.name"), System.getProperty("os.arch"));
        System.out.println("platform=" + here + " (os.name=" + System.getProperty("os.name")
                + ", os.arch=" + System.getProperty("os.arch") + ", java " + Runtime.version() + ")");

        if (System.getProperty(NativeLoader.LIB_PROPERTY) != null) {
            System.out.println("FAIL: run without -D" + NativeLoader.LIB_PROPERTY);
            System.exit(2);
        }
        if (expected != null && !expected.equals(here)) {
            System.out.println("FAIL: expected platform " + expected + ", got " + here);
            fails++;
        }

        int abi = Proof.abiVersion();
        System.out.println("source=" + Proof.source());
        System.out.println("location=" + Proof.location());
        if (Proof.source() != NativeLoader.Source.BUNDLED) {
            System.out.println("FAIL: the kernel did not come from the jar");
            fails++;
        }
        if (abi != 2) {
            System.out.println("FAIL: ABI " + abi + ", expected 2");
            fails++;
        }

        Proof.Result r = Proof.compute("SAW-KAT-FIXED-KEY", "kat-device-hash", "chal_kat0000000001",
                7654321L, "[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]",
                Proof.Versions.CURRENT, true);
        String gpv = Crypto.hex(Base64.getDecoder().decode(r.gpv()));
        System.out.println("gpv=" + gpv);
        if (!EXPECTED_KAT_GPV_HEX.equals(gpv)) {
            System.out.println("FAIL: the GPV proof is not the golden KAT vector");
            fails++;
        }
        if (r.proof() == null || r.proof().isEmpty()) {
            System.out.println("FAIL: no proof");
            fails++;
        }

        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("JarSmoke: the jar's kernel loads and computes the known answer");
    }
}
