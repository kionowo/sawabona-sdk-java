package dev.sawabona.sdk;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/**
 * The README's examples must actually run.
 *
 * They did not once: the quick start built a client with no pinned key, and the
 * constructor refused it, so the first thing a new integrator copied threw.
 *
 * The quick start now names the hosted engine, whose key is built into the SDK,
 * so it needs no key at all. A self-hosted engine is the README's "Trust and
 * production" example, which pins one. This test builds exactly what the README
 * shows, so the page and the constructor cannot drift apart again.
 */
public final class QuickStartDocTest {

    /** A self-hosted engine's key, as the README tells the reader to embed it. */
    private static final String PUBKEY_B64 = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";

    private static int fails = 0;

    private static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    /** The README's quick start, verbatim but for the cache directory. */
    private static Client.Config quickStartConfig(Path dir) {
        Client.Config cfg = new Client.Config();
        cfg.serverUrl = "https://api.sawabona.dev";
        cfg.licenseKey = "saw_...";
        cfg.productSlug = "my-product";
        cfg.cacheDir = dir.toString();
        return cfg;
    }

    /** The README's self-hosted example, verbatim but for the cache directory. */
    private static Client.Config selfHostedConfig(Path dir) {
        Client.Config cfg = new Client.Config();
        cfg.serverUrl = "https://licence.example.com";
        cfg.licenseKey = "saw_...";
        cfg.productSlug = "my-product";
        cfg.trustedKeys = Map.of("ed25519-catalog-1", PUBKEY_B64);
        cfg.cacheDir = dir.toString();
        return cfg;
    }

    public static void main(String[] args) throws Exception {
        System.out.println("sawabona-sdk-java quick-start documentation test:");
        Path dir = Files.createTempDirectory("sawabona-java-docs");

        try {
            Client c = new Client(quickStartConfig(dir));
            check(c.trusts("ed25519-catalog-1"),
                    "the README's quick start constructs a client that trusts the hosted engine's key");
        } catch (Exception e) {
            check(false, "the README's quick start constructs a client (" + e.getMessage() + ")");
        }

        try {
            new Client(selfHostedConfig(dir));
            check(true, "the README's self-hosted example constructs a client");
        } catch (Exception e) {
            check(false, "the README's self-hosted example constructs a client (" + e.getMessage() + ")");
        }

        // The other half of the contract: a self-hosted engine without a key
        // must still refuse, or the README would document a default that does
        // not exist.
        Client.Config bare = selfHostedConfig(dir);
        bare.trustedKeys = null;
        try {
            new Client(bare);
            check(false, "a self-hosted client with no pinned key is refused");
        } catch (SawabonaException e) {
            check(e.getMessage().contains("trust anchor") && e.getMessage().contains("Config.trustedKeys"),
                    "a self-hosted client with no pinned key is refused, saying why");
        }

        // And the documented development opt-in really is one.
        Client.Config dev = selfHostedConfig(dir);
        dev.trustedKeys = null;
        dev.allowUnsignedFallback = true;
        try {
            new Client(dev);
            check(true, "allowUnsignedFallback is the documented way to build without a key in development");
        } catch (Exception e) {
            check(false, "allowUnsignedFallback builds (" + e.getMessage() + ")");
        }

        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }
}
