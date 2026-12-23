package dev.sawabona.sdk;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Offline usage must be recorded before it is called recorded.
 *
 * {@code trackUsage} answered "offline — usage tracked locally" whenever the
 * server could not be reached, without looking at whether anything had been
 * written. And the write had ways to do nothing quietly: the buffer lived
 * INSIDE the cached token entry, so a licence that had never validated had
 * nowhere to put an event and {@code addDelta} returned; a full buffer
 * returned; an unwritable directory was swallowed by {@code withLock}.
 *
 * In each case the caller dropped an event it believed was safe.
 */
public final class SpoolDurabilityTest {

    private static int fails = 0;

    private static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    private static long units(Cache cache, String eventType) {
        return Cache.bufferedUnits(cache.allBufferedDeltas(), eventType);
    }

    public static void main(String[] args) throws Exception {
        System.out.println("sawabona-sdk-java offline spool durability:");
        Path dir = Files.createTempDirectory("sawabona-java-spool");

        // Nothing has ever validated: the case that used to be dropped.
        Cache fresh = new Cache(dir.toString(), "NEVER-VALIDATED", "test-device", 1_000_000);
        check(fresh.bumpDelta("api_call", 3), "an event is recorded before any token exists");
        check(units(fresh, "api_call") == 3, "and it is still there afterwards");

        // Staleness governs whether a TOKEN may be served, not whether usage may
        // be written down.
        Cache stale = new Cache(dir.toString(), "STALE", "test-device", 1);
        Map<String,Object> old = new LinkedHashMap<>();
        old.put("token", "old");
        old.put("features", new java.util.ArrayList<Object>());
        old.put("expires_at", "");
        old.put("usage_deltas", new LinkedHashMap<String,Object>());
        old.put("cached_at", (System.currentTimeMillis() / 1000.0) - 7200 * 24);
        stale.save(old);
        check(stale.load() == null, "the entry really is stale");
        check(stale.bumpDelta("api_call", 2), "a stale entry does not stop an event being recorded");
        check(units(stale, "api_call") == 2, "and the units are there");

        // A failure the SDK cannot repair for itself: closing the cache
        // directory proves nothing (it recreates its own), so the PARENT is
        // closed here, before the directory exists.
        Path parent = dir.resolve("closed");
        Files.createDirectory(parent);
        Set<PosixFilePermission> shut = EnumSet.of(
                PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE);
        Files.setPosixFilePermissions(parent, shut);
        try {
            Cache walled = new Cache(parent.resolve("cache").toString(), "K", "test-device", 1_000_000);
            check(!walled.bumpDelta("api_call", 1), "an unwritable cache directory is reported");
        } finally {
            Files.setPosixFilePermissions(parent, EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE));
        }

        // A full buffer is an answer, not a silent drop.
        Cache bounded = new Cache(dir.toString(), "BOUNDED", "test-device", 1_000_000);
        int cap = Cache.maxOfflineUsageEvents();
        boolean lastFitted = true;
        for (int i = 0; i <= cap; i++) lastFitted = bounded.bumpDelta("evt" + i, 1);
        check(!lastFitted, "a full buffer is reported, not silently dropped (cap " + cap + ")");

        // A refused licence owes nobody its buffered units.
        Cache doomed = new Cache(dir.toString(), "DOOMED", "test-device", 1_000_000);
        doomed.bumpDelta("api_call", 4);
        doomed.invalidate();
        check(doomed.takeUsageDeltas().isEmpty(), "invalidating a licence drops its buffered usage");

        // Anything an older version left inside the entry is still drained.
        Cache upgraded = new Cache(dir.toString(), "UPGRADED", "test-device", 1_000_000);
        Map<String,Object> legacy = new LinkedHashMap<>();
        legacy.put("token", "tok");
        legacy.put("features", new java.util.ArrayList<Object>());
        legacy.put("expires_at", "");
        Map<String,Object> bucket = new LinkedHashMap<>();
        bucket.put("units", 7L);
        bucket.put("idempotency_key", "legacy");
        Map<String,Object> deltas = new LinkedHashMap<>();
        deltas.put("api_call", new java.util.ArrayList<>(java.util.List.of(bucket)));
        legacy.put("usage_deltas", deltas);
        legacy.put("cached_at", System.currentTimeMillis() / 1000.0);
        upgraded.save(legacy);
        upgraded.rebufferDelta("api_call", 2, "fresh");
        long total = 0;
        for (Cache.BufferedDelta d : upgraded.takeUsageDeltas().getOrDefault("api_call", java.util.List.of())) {
            total += d.quantity();
        }
        check(total == 9, "an upgrade strands nothing (7 + 2), got " + total);

        // ── A legacy entry that is ALSO stale ────────────────────────────────
        //
        // The case above used a FRESH entry, so it never touched the grace
        // window. This one is past it, which is the ordinary state of a machine
        // that has been offline for a while — and the moment its usage is about
        // to be reported, because a validation has just succeeded.
        //
        // Three sites read that entry to preserve its units, and all three used
        // to read it through the grace window: the read returned null, and the
        // units were erased by the very token that arrived to report them.
        Cache staleLegacy = new Cache(dir.toString(), "STALE-LEGACY", "test-device", 1);
        Map<String,Object> stranded = new LinkedHashMap<>();
        stranded.put("token", "old");
        stranded.put("features", new java.util.ArrayList<Object>());
        stranded.put("expires_at", "");
        Map<String,Object> strandedBucket = new LinkedHashMap<>();
        strandedBucket.put("units", 5L);
        strandedBucket.put("idempotency_key", "stale-legacy");
        Map<String,Object> strandedDeltas = new LinkedHashMap<>();
        strandedDeltas.put("api_call", new java.util.ArrayList<>(java.util.List.of(strandedBucket)));
        stranded.put("usage_deltas", strandedDeltas);
        stranded.put("cached_at", (System.currentTimeMillis() / 1000.0) - 7200 * 24);
        staleLegacy.save(stranded);
        check(staleLegacy.load() == null, "the legacy entry is past its grace window");
        check(units(staleLegacy, "api_call") == 5, "its units are on disk");

        // The fresh token arrives. It carries no usage of its own, as a server
        // token never does.
        Map<String,Object> arrived = new LinkedHashMap<>();
        arrived.put("token", "new");
        arrived.put("features", new java.util.ArrayList<Object>());
        arrived.put("expires_at", "");
        arrived.put("usage_deltas", new LinkedHashMap<String,Object>());
        arrived.put("cached_at", System.currentTimeMillis() / 1000.0);
        staleLegacy.save(arrived);
        check(units(staleLegacy, "api_call") == 5,
                "a fresh token does not erase what a stale entry buffered, got "
                        + units(staleLegacy, "api_call"));

        // And the claim returns them, under their original key — a replaced key
        // would defeat the server's dedup if an earlier POST did land.
        Map<String,java.util.List<Cache.BufferedDelta>> claimed = staleLegacy.claimUsageDeltas();
        long claimedUnits = 0;
        String claimedKey = null;
        for (Cache.BufferedDelta d : claimed.getOrDefault("api_call", java.util.List.of())) {
            claimedUnits += d.quantity();
            claimedKey = d.idempotencyKey();
        }
        check(claimedUnits == 5, "a claim returns the stale entry's units, got " + claimedUnits);
        check("stale-legacy".equals(claimedKey), "and keeps its idempotency key, got " + claimedKey);

        // A replay that does not land puts it back, and it is still there.
        staleLegacy.releaseDelta("api_call", 5, "stale-legacy");
        check(units(staleLegacy, "api_call") == 5,
                "a failed replay leaves the units buffered, got " + units(staleLegacy, "api_call"));

        // The other door: a claim straight off a stale entry, with no save in
        // between. Same read, same defect, so it gets its own case.
        Cache staleDrain = new Cache(dir.toString(), "STALE-DRAIN", "test-device", 1);
        Map<String,Object> forgotten = new LinkedHashMap<>();
        forgotten.put("token", "old");
        forgotten.put("features", new java.util.ArrayList<Object>());
        forgotten.put("expires_at", "");
        Map<String,Object> forgottenBucket = new LinkedHashMap<>();
        forgottenBucket.put("units", 11L);
        forgottenBucket.put("idempotency_key", "forgotten");
        Map<String,Object> forgottenDeltas = new LinkedHashMap<>();
        forgottenDeltas.put("api_call", new java.util.ArrayList<>(java.util.List.of(forgottenBucket)));
        forgotten.put("usage_deltas", forgottenDeltas);
        forgotten.put("cached_at", (System.currentTimeMillis() / 1000.0) - 7200 * 24);
        staleDrain.save(forgotten);
        long drained = 0;
        for (Cache.BufferedDelta d :
                staleDrain.takeUsageDeltas().getOrDefault("api_call", java.util.List.of())) {
            drained += d.quantity();
        }
        check(drained == 11, "draining a stale entry strands nothing, got " + drained);

        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }
}
