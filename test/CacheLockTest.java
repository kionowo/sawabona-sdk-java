package dev.sawabona.sdk;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Multi-PROCESS stress test for the per-license inter-process cache lock.
 * Seeds one shared cache entry, then spawns several REAL JVM
 * processes ({@link CacheLockProcess}) that concurrently apply usage deltas to
 * it. Asserts that:
 *   1. no delta is lost or duplicated — the final counter equals the exact
 *      number of increments issued across all processes;
 *   2. the cache file is still HMAC-sealed and parseable afterwards.
 *
 * Without the lock, the load→modify→write of {@code bumpDelta} interleaves
 * across processes and increments are silently dropped.
 *
 * Standalone: needs only Cache + Crypto + Json (no native FFI kernel), so it
 * compiles and runs without building the proof library.
 */
public final class CacheLockTest {

    static final String LICENSE_KEY = "SAW-LOCK-TEST-KEY";
    static final String DEVICE_HASH = "lock-test-device-hash";
    static final String EVENT = "api_call";
    static final int GRACE_HOURS = 1_000_000; // never stale during the test
    static final int PROCESSES = 4;
    static final int PER_PROCESS = 75;
    static final int EXPECTED = PROCESSES * PER_PROCESS;

    static int fails = 0;
    static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    public static void main(String[] args) throws Exception {
        Path cacheDir = Files.createTempDirectory("sawabona-lock-test-");
        try {
            // 1. Seed a valid entry with an empty usage_deltas map.
            Cache seed = new Cache(cacheDir.toString(), LICENSE_KEY, DEVICE_HASH, GRACE_HOURS);
            Map<String,Object> inner = new LinkedHashMap<>();
            inner.put("token", "seed-token");
            inner.put("features", new ArrayList<Object>());
            inner.put("expires_at", "");
            inner.put("usage_deltas", new LinkedHashMap<String,Object>());
            inner.put("cached_at", (double) (System.currentTimeMillis() / 1000L));
            seed.save(inner);
            check(seed.load() != null, "seed entry saved and reloads");

            // 2. Spawn PROCESSES separate JVMs, each doing PER_PROCESS bumps.
            String javaBin = System.getProperty("java.home") + "/bin/java";
            String classpath = System.getProperty("java.class.path");
            List<Process> procs = new ArrayList<>();
            for (int i = 0; i < PROCESSES; i++) {
                ProcessBuilder pb = new ProcessBuilder(
                        javaBin, "-cp", classpath,
                        "dev.sawabona.sdk.CacheLockProcess",
                        cacheDir.toString(), LICENSE_KEY, DEVICE_HASH,
                        Integer.toString(GRACE_HOURS), EVENT, Integer.toString(PER_PROCESS));
                // Every bump is new usage, hence its own bucket: lift the per-event
                // bucket cap so the storm measures the lock, not the bound.
                pb.environment().put("SAWABONA_OFFLINE_USAGE_MAX_EVENTS", Integer.toString(EXPECTED + 1));
                pb.redirectErrorStream(true);
                pb.redirectOutput(ProcessBuilder.Redirect.INHERIT);
                procs.add(pb.start());
            }
            int spawned = procs.size();
            boolean allExited0 = true;
            for (Process p : procs) {
                if (p.waitFor() != 0) allExited0 = false;
            }
            check(spawned == PROCESSES, "spawned " + PROCESSES + " real JVM processes");
            check(allExited0, "all worker processes exited cleanly");

            // 3. The final counter must equal EVERY increment issued — no loss,
            //    no duplication.
            Map<String,Object> finalEntry = seed.load();
            check(finalEntry != null, "cache file still parseable + HMAC-valid after the storm");
            long total = -1;
            if (finalEntry != null) {
                total = Cache.bufferedUnits(seed.allBufferedDeltas(), EVENT);
            }
            check(total == EXPECTED,
                    "delta counter == " + EXPECTED + " (got " + total + ") — no delta lost or duplicated");
        } finally {
            deleteRecursive(cacheDir);
        }

        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }

    static void deleteRecursive(Path dir) {
        try {
            if (!Files.exists(dir)) return;
            Files.walk(dir)
                    .sorted((a, b) -> b.getNameCount() - a.getNameCount())
                    .forEach(p -> { try { Files.deleteIfExists(p); } catch (IOException ignore) { } });
        } catch (IOException ignore) { }
    }
}
