package dev.sawabona.sdk;

/**
 * Child worker for {@link CacheLockTest}. Runs in its OWN JVM process (spawned
 * via ProcessBuilder) and applies {@code count} usage deltas of quantity 1 to
 * a single shared cache entry — exercising the inter-PROCESS entry lock, which
 * is the only thing a {@link java.nio.channels.FileLock} actually protects.
 *
 * args: cacheDir  licenseKey  deviceHash  graceHours  eventType  count
 */
public final class CacheLockProcess {
    public static void main(String[] args) {
        String cacheDir   = args[0];
        String licenseKey = args[1];
        String deviceHash = args[2];
        int    graceHours = Integer.parseInt(args[3]);
        String eventType  = args[4];
        int    count      = Integer.parseInt(args[5]);

        Cache cache = new Cache(cacheDir, licenseKey, deviceHash, graceHours);
        for (int i = 0; i < count; i++) {
            cache.bumpDelta(eventType, 1);
        }
    }
}
