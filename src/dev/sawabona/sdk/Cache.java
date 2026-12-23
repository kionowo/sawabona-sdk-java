package dev.sawabona.sdk;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * HMAC-sealed, one-file-per-license token cache. Mirrors the other SDKs:
 * seal key = bytes of {@code sha256_hex("cache:" + deviceHash)}, MAC =
 * HMAC-SHA256 over the compact serialized inner object.
 *
 * <h2>Inter-process locking</h2>
 * Every read-modify-write on a cache entry (save/replace, usage-delta bump,
 * invalidate) serialises on an EXCLUSIVE lock held on a {@code .lock} file
 * ADJACENT to the entry — never on the entry itself, because the entry is
 * atomically replaced ({@link Files#move} + {@code ATOMIC_MOVE}), which would
 * swap the locked inode out from under a waiting process. Ported from the
 * Python reference ({@code sawabona_sdk._cache._entry_lock}); there POSIX uses
 * {@code fcntl.flock}. In the JVM the {@link FileLock} gives cross-PROCESS
 * exclusion, but it is per-JVM and throws {@code OverlappingFileLockException}
 * on a second overlapping lock from the SAME JVM instead of blocking — so a
 * per-entry {@link ReentrantLock} is layered underneath to serialise THREADS
 * within one JVM. The lock file is created once and never deleted (unlinking
 * lock files is itself racy).
 */
final class Cache {
    private final Path dir;
    private final String licenseKey;
    private final byte[] sealKey;
    private final int graceHours;

    // Per-entry intra-JVM mutex, keyed by the absolute lock-file path so that
    // two Cache instances for the same entry (same dir + license) in one JVM
    // share the mutex. FileLock alone does NOT serialise threads (see class doc).
    private static final ConcurrentHashMap<String, ReentrantLock> JVM_LOCKS =
            new ConcurrentHashMap<>();

    Cache(String cacheDir, String licenseKey, String deviceHash, int graceHours) {
        this.dir = Path.of(cacheDir);
        this.licenseKey = licenseKey;
        this.sealKey = Crypto.sha256Hex(("cache:" + deviceHash).getBytes(StandardCharsets.UTF_8))
                .getBytes(StandardCharsets.UTF_8);
        this.graceHours = graceHours;
    }

    private Path path() {
        String keyHash = Crypto.sha256Hex(licenseKey.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
        return dir.resolve("license_" + keyHash + ".json");
    }

    /**
     * Where offline usage is buffered, SEPARATE from the cached token.
     *
     * It used to live inside the token entry, so a licence that had never
     * validated had nowhere to put an event: addDelta loaded the entry, found
     * none and returned, while trackUsage went on reporting "offline — usage
     * tracked locally". A usage event happens before anything has been
     * validated, which is the normal order, so its home cannot be the
     * validation's home. Same seal and the SAME lock as the entry.
     */
    private Path spoolPath() {
        String keyHash = Crypto.sha256Hex(licenseKey.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
        return dir.resolve("license_" + keyHash + ".usage.json");
    }

    // .lock sibling of the entry — locked, never read/written/replaced.
    private Path lockPath() {
        String keyHash = Crypto.sha256Hex(licenseKey.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
        return dir.resolve("license_" + keyHash + ".lock");
    }

    private String mac(String serialized) {
        return Crypto.hmacSha256Hex(sealKey, serialized.getBytes(StandardCharsets.UTF_8));
    }

    // ---- lock protocol -----------------------------------------------------

    @FunctionalInterface
    private interface LockedAction<T> { T run() throws IOException; }

    /**
     * Run {@code body} while holding the exclusive entry lock (thread-safe
     * within this JVM AND across processes). Returns {@code fallback} if the
     * lock cannot be acquired (e.g. the cache dir cannot be created) — callers
     * already treat that as "cache unavailable".
     */
    private <T> T withLock(T fallback, LockedAction<T> body) {
        try {
            ensureDir();
        } catch (IOException e) {
            return fallback; // cannot even create the dir → cache unavailable
        }
        Path lp = lockPath();
        ReentrantLock jvmLock =
                JVM_LOCKS.computeIfAbsent(lp.toAbsolutePath().normalize().toString(), k -> new ReentrantLock());
        jvmLock.lock();
        try (FileChannel ch = FileChannel.open(lp, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
             FileLock ignored = ch.lock()) { // exclusive; blocks until acquired
            restrictPermissions(lp); // best-effort 0600 on the lock file
            return body.run();
        } catch (IOException e) {
            return fallback;
        } finally {
            jvmLock.unlock();
        }
    }

    // ---- public API (each acquires the entry lock) -------------------------

    Map<String,Object> load() {
        return withLock(null, this::loadLocked);
    }

    void save(Map<String,Object> inner) {
        // Whole read-modify-write under ONE lock. A fresh server token carries no
        // usage deltas, so writing it verbatim would silently ERASE deltas that
        // bumpDelta accumulated while offline. Re-read the current entry
        // under the SAME lock and MERGE its buffered buckets into the new entry.
        // Read RAW, whatever the existing entry's age. It used to be read through
        // the grace window, so a machine offline longer than that window had its
        // buffered usage erased by the very validation that came back — the
        // worst moment for it, because that is when the units were about to be
        // reported. Only the BUCKETS are taken from it; its token and claims are
        // replaced by the new entry as before. Mirrors Python save_token / Go
        // saveCache.
        withLock((Void) null, () -> {
            Map<String,Object> existing = rawEntryLocked();
            normalizeUsage(inner);
            if (existing != null) {
                Map<String,List<Map<String,Object>>> prior = buckets(existing);
                if (!prior.isEmpty()) {
                    // Every surviving bucket keeps its key verbatim — a replaced
                    // key would defeat server-side dedup on a lost response. A
                    // bucket the new entry also carries under the SAME key is
                    // summed; any other stays its own bucket.
                    inner.put("usage_deltas", mergeBuckets(prior, buckets(inner)));
                }
            }
            saveLocked(inner);
            return null;
        });
    }

    /**
     * Buffer genuinely new offline usage for {@code eventType}. It becomes its
     * own bucket under a freshly minted idempotency key: new usage is never
     * folded into a bucket that may already have been committed server-side
     * under another key.
     */
    boolean bumpDelta(String eventType, long quantity) {
        return addDelta(eventType, quantity, null);
    }

    /**
     * Re-buffer a delta whose replay POST failed — or whose live POST response
     * was lost — preserving {@code idempotencyKey} VERBATIM so a server that
     * already committed the increment (but dropped the response) dedups the retry
     * instead of double-billing. Units join only a bucket carrying the SAME
     * key; any other key stays an independent bucket.
     */
    boolean rebufferDelta(String eventType, long quantity, String idempotencyKey) {
        return addDelta(eventType, quantity, idempotencyKey);
    }

    // Whole read-modify-write under ONE lock: another process cannot slip a
    // save/bump between our load and our write, so no delta is lost or
    // duplicated. Re-reads the freshest on-disk state before merging.
    /**
     * Buffer one offline usage delta and REPORT whether it landed on disk.
     *
     * It returned nothing before, and every failure was silent: no cached
     * token, a full buffer, an unwritable directory. The caller was told the
     * event was recorded and went on.
     */
    private boolean addDelta(String eventType, long quantity, String providedKey) {
        return withLock(Boolean.FALSE, () -> {
            Map<String,Object> inner = readSealedLocked(spoolPath());
            if (inner == null) inner = new LinkedHashMap<>();
            Map<String,List<Map<String,Object>>> deltas = buckets(inner);
            int cap = maxOfflineUsageEvents();
            if (!deltas.containsKey(eventType) && deltas.size() >= cap) {
                // Bound the buffer: cap distinct event types. Dropped — and
                // the caller is told, rather than left believing it was written.
                return Boolean.FALSE;
            }
            List<Map<String,Object>> list = deltas.computeIfAbsent(eventType, k -> new ArrayList<>());
            Map<String,Object> same = null;
            if (providedKey != null) {
                for (Map<String,Object> b : list) {
                    if (providedKey.equals(b.get("idempotency_key"))) { same = b; break; }
                }
            }
            if (same != null) {
                // The same logical event — a re-buffer after a lost or failed replay.
                same.put("units", asLong(same.get("units"), 0) + quantity);
            } else if (list.size() >= cap) {
                // Bound one event type's bucket list too: a storm of distinct keys
                // cannot grow it without limit.
                return Boolean.FALSE;
            } else {
                list.add(bucket(quantity, providedKey != null ? providedKey : UUID.randomUUID().toString()));
            }
            inner.put("usage_deltas", deltas);
            writeSealedLocked(spoolPath(), inner);
            return Boolean.TRUE;
        });
    }

    /**
     * Read the buffered offline usage buckets AND clear them in one locked
     * operation (replay-and-clear). Runs under the SAME per-entry lock as
     * {@link #bumpDelta} / {@link #save}, so each buffered unit is claimed
     * by exactly one {@code take} — never lost (cleared before it was written),
     * never double-counted (returned here AND left on disk). Returns every
     * bucket per event type, so the caller replays each under its own key and
     * re-buffers a failed one via {@link #rebufferDelta}. Returns an empty map
     * when the entry is missing / unreadable / has no deltas (and, fail-safe, if
     * the post-clear write fails — the deltas then stay on disk for a later take
     * rather than being reported as taken). Mirrors Python take_usage_deltas.
     */
    /** One section of a spool document, or an empty map when it is absent. */
    @SuppressWarnings("unchecked")
    private static Map<String,List<Map<String,Object>>> section(Map<String,Object> inner, String name) {
        Object v = inner == null ? null : inner.get(name);
        return v instanceof Map ? (Map<String,List<Map<String,Object>>>) v : new LinkedHashMap<>();
    }

    /**
     * Move every buffered bucket into the in-flight section and return it, with
     * anything a previous run left in flight.
     *
     * The move is on disk BEFORE anything is returned, so the units are never
     * held only in memory. {@link #takeUsageDeltas} emptied the spool and handed
     * the only copy to the caller: a process that died there — or after a POST
     * the server committed but whose response was lost — lost usage the customer
     * had really consumed, silently and unrecoverably.
     *
     * Anything already in flight comes back FIRST: it is the older debt, and
     * re-sending it is safe because it carries the SAME idempotency key.
     */
    Map<String,List<BufferedDelta>> claimUsageDeltas() {
        return withLock(new LinkedHashMap<String,List<BufferedDelta>>(), () -> {
            Map<String,List<BufferedDelta>> out = new LinkedHashMap<>();
            Map<String,Object> spool = readSealedLocked(spoolPath());
            if (spool == null) spool = new LinkedHashMap<>();
            normalizeUsage(spool);
            Map<String,List<Map<String,Object>>> buffered = new LinkedHashMap<>(buckets(spool));
            Map<String,List<Map<String,Object>>> inFlight =
                    new LinkedHashMap<>(section(spool, "in_flight"));

            // An entry written before the spool existed still carries its deltas
            // inside it. Claim those too, or an upgrade strands them — and read
            // it RAW, because an entry past its grace window still holds units
            // the customer consumed.
            Map<String,Object> inner = rawEntryLocked();
            Map<String,List<Map<String,Object>>> legacy =
                    inner == null ? new LinkedHashMap<>() : buckets(inner);
            for (Map.Entry<String,List<Map<String,Object>>> e : legacy.entrySet()) {
                buffered.computeIfAbsent(e.getKey(), k -> new ArrayList<>()).addAll(e.getValue());
            }

            if (buffered.isEmpty() && inFlight.isEmpty()) return out;

            for (Map.Entry<String,List<Map<String,Object>>> e : buffered.entrySet()) {
                inFlight.computeIfAbsent(e.getKey(), k -> new ArrayList<>()).addAll(e.getValue());
            }
            Map<String,Object> doc = new LinkedHashMap<>();
            doc.put("usage_deltas", new LinkedHashMap<String,Object>());
            doc.put("in_flight", inFlight);
            // Not claimed until it is written: replaying what is still buffered
            // on disk would send it twice.
            writeSealedLocked(spoolPath(), doc);
            if (inner != null && !legacy.isEmpty()) {
                inner.put("usage_deltas", new LinkedHashMap<String,Object>());
                saveLocked(inner);
            }
            for (Map.Entry<String,List<Map<String,Object>>> e : inFlight.entrySet()) {
                List<BufferedDelta> list = new ArrayList<>();
                for (Map<String,Object> b : e.getValue()) {
                    list.add(new BufferedDelta(asLong(b.get("units"), 0), (String) b.get("idempotency_key")));
                }
                out.put(e.getKey(), list);
            }
            return out;
        });
    }

    /** Drop one in-flight bucket: the server has taken it. */
    void acknowledgeDelta(String eventType, String key) { rewriteInFlight(eventType, key, null); }

    /**
     * Put one in-flight bucket back in the buffer, under its own key. A release
     * that does not land is not a loss: the bucket stays in flight and the next
     * claim returns it.
     */
    void releaseDelta(String eventType, long units, String key) {
        rewriteInFlight(eventType, key, units);
    }

    private void rewriteInFlight(String eventType, String key, Long release) {
        withLock(Boolean.FALSE, () -> {
            Map<String,Object> spool = readSealedLocked(spoolPath());
            if (spool == null) spool = new LinkedHashMap<>();
            normalizeUsage(spool);
            Map<String,List<Map<String,Object>>> buffered = new LinkedHashMap<>(buckets(spool));
            Map<String,List<Map<String,Object>>> inFlight =
                    new LinkedHashMap<>(section(spool, "in_flight"));

            List<Map<String,Object>> kept = new ArrayList<>();
            for (Map<String,Object> b : inFlight.getOrDefault(eventType, List.of())) {
                if (!key.equals(b.get("idempotency_key"))) kept.add(b);
            }
            if (kept.isEmpty()) inFlight.remove(eventType); else inFlight.put(eventType, kept);

            if (release != null) {
                // Merge only into a bucket carrying the SAME key; a different
                // key is never merged, so replay stays strictly per-key.
                List<Map<String,Object>> list =
                        new ArrayList<>(buffered.getOrDefault(eventType, List.of()));
                Map<String,Object> same = null;
                for (Map<String,Object> b : list) if (key.equals(b.get("idempotency_key"))) same = b;
                // SET, never add: two processes can release the same
                // in-flight bucket, and adding doubled it on every such pass.
                if (same != null) {
                    same.put("units", release);
                } else {
                    Map<String,Object> fresh = new LinkedHashMap<>();
                    fresh.put("units", release);
                    fresh.put("idempotency_key", key);
                    list.add(fresh);
                }
                buffered.put(eventType, list);
            }

            Map<String,Object> doc = new LinkedHashMap<>();
            doc.put("usage_deltas", buffered);
            doc.put("in_flight", inFlight);
            writeSealedLocked(spoolPath(), doc);
            return Boolean.TRUE;
        });
    }

    Map<String,List<BufferedDelta>> takeUsageDeltas() {
        return withLock(new LinkedHashMap<String,List<BufferedDelta>>(), () -> {
            Map<String,List<BufferedDelta>> out = new LinkedHashMap<>();
            Map<String,Object> spool = readSealedLocked(spoolPath());
            Map<String,List<Map<String,Object>>> deltas =
                    spool == null ? new LinkedHashMap<>() : buckets(spool);
            // An entry written before the spool existed still carries its deltas
            // inside it. Drain those too, or an upgrade strands whatever was
            // buffered at the moment it happened — read RAW, so a stale entry's
            // units are drained rather than dropped.
            Map<String,Object> inner = rawEntryLocked();
            Map<String,List<Map<String,Object>>> legacy =
                    inner == null ? new LinkedHashMap<>() : buckets(inner);
            for (Map.Entry<String,List<Map<String,Object>>> e : legacy.entrySet()) {
                deltas.computeIfAbsent(e.getKey(), k -> new ArrayList<>()).addAll(e.getValue());
            }
            if (deltas.isEmpty()) return out;
            Map<String,List<BufferedDelta>> taken = new LinkedHashMap<>();
            for (Map.Entry<String,List<Map<String,Object>>> e : deltas.entrySet()) {
                List<BufferedDelta> list = new ArrayList<>();
                for (Map<String,Object> b : e.getValue()) {
                    list.add(new BufferedDelta(asLong(b.get("units"), 0), (String) b.get("idempotency_key")));
                }
                taken.put(e.getKey(), list);
            }
            Map<String,Object> clearedSpool = new LinkedHashMap<>();
            clearedSpool.put("usage_deltas", new LinkedHashMap<String,Object>());
            writeSealedLocked(spoolPath(), clearedSpool);
            if (inner != null && !legacy.isEmpty()) {
                inner.put("usage_deltas", new LinkedHashMap<String,Object>());
                saveLocked(inner);
            }
            // may throw → withLock returns the empty fallback, deltas stay on disk
            out.putAll(taken);  // only reached once the clear is durably written
            return out;
        });
    }

    /** A buffered offline usage bucket: a quantity plus the stable idempotency
     *  key that dedups its replay POST. One event type may hold several. */
    record BufferedDelta(long quantity, String idempotencyKey) {}

    /** Buffered units for {@code eventType} in a loaded entry, across every bucket. */
    static long bufferedUnits(Map<String,Object> inner, String eventType) {
        long total = 0;
        for (Map<String,Object> b : buckets(inner).getOrDefault(eventType, List.of())) {
            total += asLong(b.get("units"), 0);
        }
        return total;
    }

    // ---- bucket shape ------------------------------------------------------

    /**
     * Bring {@code usage_deltas} to the bucket-list shape, in place:
     * {@code {event_type: [{units, idempotency_key}, ...]}}. Entries written by
     * earlier versions held ONE quantity per event type, with its key in a
     * parallel {@code usage_delta_keys} map. Each becomes a one-bucket list
     * carrying that key; a quantity that had no key gets a fresh one, as the old
     * replay did. The parallel map is dropped.
     */
    @SuppressWarnings("unchecked")
    static void normalizeUsage(Map<String,Object> inner) {
        Object raw = inner.get("usage_deltas");
        Object lk = inner.remove("usage_delta_keys");
        Map<String,Object> legacyKeys = (lk instanceof Map) ? (Map<String,Object>) lk : Map.of();
        Map<String,Object> normalized = new LinkedHashMap<>();
        if (raw instanceof Map) {
            for (Map.Entry<String,Object> e : ((Map<String,Object>) raw).entrySet()) {
                List<Object> list = new ArrayList<>();
                if (e.getValue() instanceof List<?> l) {
                    for (Object o : l) {
                        if (o instanceof Map<?,?> m && m.get("idempotency_key") instanceof String k && !k.isEmpty()) {
                            list.add(bucket(asLong(m.get("units"), 0), k));
                        }
                    }
                } else if (e.getValue() instanceof Number n && n.longValue() != 0) {
                    String k = (legacyKeys.get(e.getKey()) instanceof String s && !s.isEmpty())
                            ? s : UUID.randomUUID().toString();
                    list.add(bucket(n.longValue(), k));
                }
                if (!list.isEmpty()) normalized.put(e.getKey(), list);
            }
        }
        inner.put("usage_deltas", normalized);
    }

    // The bucket lists of a normalized entry, as a mutable typed view.
    @SuppressWarnings("unchecked")
    private static Map<String,List<Map<String,Object>>> buckets(Map<String,Object> inner) {
        Object d = inner.get("usage_deltas");
        return (d instanceof Map) ? (Map<String,List<Map<String,Object>>>) (Map<?,?>) d : new LinkedHashMap<>();
    }

    private static Map<String,Object> bucket(long units, String key) {
        Map<String,Object> b = new LinkedHashMap<>();
        b.put("units", units);
        b.put("idempotency_key", key);
        return b;
    }

    // prior plus incoming: same key sums, a different key is its own bucket.
    private static Map<String,Object> mergeBuckets(Map<String,List<Map<String,Object>>> prior,
                                                   Map<String,List<Map<String,Object>>> incoming) {
        Map<String,List<Map<String,Object>>> merged = new LinkedHashMap<>();
        for (Map.Entry<String,List<Map<String,Object>>> e : prior.entrySet()) {
            List<Map<String,Object>> copy = new ArrayList<>();
            for (Map<String,Object> b : e.getValue()) copy.add(new LinkedHashMap<>(b));
            merged.put(e.getKey(), copy);
        }
        for (Map.Entry<String,List<Map<String,Object>>> e : incoming.entrySet()) {
            List<Map<String,Object>> target = merged.computeIfAbsent(e.getKey(), k -> new ArrayList<>());
            for (Map<String,Object> b : e.getValue()) {
                Map<String,Object> same = null;
                for (Map<String,Object> t : target) {
                    if (t.get("idempotency_key").equals(b.get("idempotency_key"))) { same = t; break; }
                }
                if (same != null) same.put("units", asLong(same.get("units"), 0) + asLong(b.get("units"), 0));
                else target.add(new LinkedHashMap<>(b));
            }
        }
        return new LinkedHashMap<>(merged);
    }

    // Named default; env-overridable (SAWABONA_OFFLINE_USAGE_MAX_EVENTS), as in
    // the Python and TypeScript SDKs. Bounds both distinct event types and the
    // buckets one event type may hold.
    static final int DEFAULT_OFFLINE_USAGE_MAX_EVENTS = 256;

    static int maxOfflineUsageEvents() {
        String raw = System.getenv("SAWABONA_OFFLINE_USAGE_MAX_EVENTS");
        if (raw != null && !raw.isEmpty()) {
            try {
                int v = Integer.parseInt(raw.trim());
                if (v > 0) return v;
            } catch (NumberFormatException ignore) { /* fall back to the default */ }
        }
        return DEFAULT_OFFLINE_USAGE_MAX_EVENTS;
    }

    /**
     * Delete the cached token and the usage spool, under the entry lock.
     *
     * Throws when a file could not be removed. A missing file is not a
     * failure; one still there is, because whoever reads this directory next
     * would find the refused licence in it. Both removals are attempted before
     * the first failure is thrown. A lock that cannot be taken is a failure
     * only when there is something to remove. Mirrors
     * {@code _cache.py::invalidate}.
     */
    void invalidate() throws IOException {
        // The spool goes too: the licence is refused, so usage buffered for it
        // is owed to nobody and must not be replayed under a later token.
        Path[] paths = {path(), spoolPath()};
        List<IOException> failures = new ArrayList<>();
        Path lp = lockPath();
        ReentrantLock jvmLock =
                JVM_LOCKS.computeIfAbsent(lp.toAbsolutePath().normalize().toString(), k -> new ReentrantLock());
        jvmLock.lock();
        try {
            ensureDir();
            try (FileChannel ch = FileChannel.open(lp, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                 FileLock ignored = ch.lock()) {
                restrictPermissions(lp);
                for (Path p : paths) {
                    try {
                        Files.deleteIfExists(p);
                    } catch (IOException e) {
                        failures.add(e);
                    }
                }
            }
        } catch (IOException lockFailure) {
            for (Path p : paths) {
                if (Files.exists(p, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                    failures.add(lockFailure);
                    break;
                }
            }
        } finally {
            jvmLock.unlock();
        }
        if (!failures.isEmpty()) throw failures.get(0);
    }

    // ---- locked primitives (caller holds the entry lock) -------------------

    /**
     * Read + unseal one of our sealed files, with NO staleness check.
     *
     * Buffered usage does not expire because a token did: the age of a cached
     * VALIDATION says nothing about units a customer has already consumed. Only
     * {@link #loadLocked()} applies the grace window, and only to the entry.
     */
    @SuppressWarnings("unchecked")
    private Map<String,Object> readSealedLocked(Path p) {
        try {
            byte[] raw = Files.readAllBytes(p);
            Object outer = Json.parse(new String(raw, StandardCharsets.UTF_8));
            if (!(outer instanceof Map)) return null;
            Object data = ((Map<String,Object>) outer).get("data");
            Object storedMac = ((Map<String,Object>) outer).get("mac");
            if (!(data instanceof String) || !(storedMac instanceof String)) return null;
            if (!constantTimeEquals(mac((String) data), (String) storedMac)) return null; // tampered
            Object inner = Json.parse((String) data);
            return (inner instanceof Map) ? (Map<String,Object>) inner : null;
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    /** Everything currently buffered, in the shape a loaded entry has.
     *
     * Returns {@code {"usage_deltas": {...}}} merging the spool with anything an
     * older version left inside the entry, so a reader written against a loaded
     * entry works on it unchanged. The buffer moved; its readers should not each
     * have to learn where it went. */
    Map<String,Object> allBufferedDeltas() {
        return withLock(new LinkedHashMap<String,Object>(), () -> {
            Map<String,List<Map<String,Object>>> merged = new LinkedHashMap<>();
            for (Path p : new Path[] { spoolPath(), path() }) {
                Map<String,Object> inner = readSealedLocked(p);
                if (inner == null) continue;
                // An entry written by an earlier version holds ONE quantity per
                // event, not a list of buckets. readSealedLocked is deliberately
                // raw — no staleness check, no reshaping — so the normalising
                // belongs here, before anything treats the value as a list.
                normalizeUsage(inner);
                for (Map.Entry<String,List<Map<String,Object>>> e : buckets(inner).entrySet()) {
                    merged.computeIfAbsent(e.getKey(), k -> new ArrayList<>()).addAll(e.getValue());
                }
                // In-flight buckets count too: units the customer used that the
                // server has not yet acknowledged. A quota that stops seeing
                // them for the length of a replay FAILS OPEN.
                for (Map.Entry<String,List<Map<String,Object>>> e : section(inner, "in_flight").entrySet()) {
                    merged.computeIfAbsent(e.getKey(), k -> new ArrayList<>()).addAll(e.getValue());
                }
            }
            Map<String,Object> out = new LinkedHashMap<>();
            out.put("usage_deltas", merged);
            return out;
        });
    }

    /**
     * The entry as it is on disk, WHATEVER ITS AGE, with its usage reshaped.
     *
     * The three callers of this want the same thing: units a customer has
     * already consumed and that nothing has reported yet. All three used to go
     * through {@link #loadLocked()}, which returns null past {@code graceHours}
     * — so on a machine that had been offline longer than the grace window, an
     * upgrade or the next successful validation ERASED that usage. The units
     * were consumed; the age of a cached validation says nothing about them.
     *
     * {@code graceHours} belongs to exactly one decision: whether the cached
     * token may still authorise offline operation. That is {@link #loadLocked()},
     * and it stays there.
     */
    private Map<String,Object> rawEntryLocked() {
        Map<String,Object> inner = readSealedLocked(path());
        // `readSealedLocked` is deliberately raw — no age check, no reshaping —
        // so an entry from an earlier version, which holds one quantity per
        // event rather than a list of buckets, is reshaped here.
        if (inner != null) normalizeUsage(inner);
        return inner;
    }

    @SuppressWarnings("unchecked")
    private Map<String,Object> loadLocked() {
        try {
            byte[] raw = Files.readAllBytes(path());
            Object outer = Json.parse(new String(raw, StandardCharsets.UTF_8));
            if (!(outer instanceof Map)) return null;
            Object data = ((Map<String,Object>) outer).get("data");
            Object storedMac = ((Map<String,Object>) outer).get("mac");
            if (!(data instanceof String) || !(storedMac instanceof String)) return null;
            if (!constantTimeEquals(mac((String) data), (String) storedMac)) return null; // tampered
            Object inner = Json.parse((String) data);
            if (!(inner instanceof Map)) return null;
            Map<String,Object> m = (Map<String,Object>) inner;
            double cachedAt = asDouble(m.get("cached_at"), 0);
            double ageH = (System.currentTimeMillis() / 1000.0 - cachedAt) / 3600.0;
            if (ageH > graceHours) return null; // stale
            normalizeUsage(m); // an entry written by an earlier version loads as buckets
            return m;
        } catch (IOException e) {
            return null; // missing
        } catch (RuntimeException e) {
            // Corrupt cache: the hand-rolled parser throws IllegalArgumentException /
            // StringIndexOutOfBoundsException / ClassCastException on malformed input.
            // Treat any unreadable cache as a miss (mirrors C/Go) rather than crashing.
            return null;
        }
    }

    private void saveLocked(Map<String,Object> inner) throws IOException {
        writeSealedLocked(path(), inner);
    }

    private void writeSealedLocked(Path target, Map<String,Object> inner) throws IOException {
        String serialized = Json.write(inner);
        Map<String,Object> outer = new LinkedHashMap<>();
        outer.put("data", serialized);
        outer.put("mac", mac(serialized));
        Path p = target;
        // UNIQUE temp file (concurrent writers must not collide on a fixed name),
        // then an atomic rename onto the entry so a reader never sees a partial file.
        Path tmp = Files.createTempFile(dir, "license_", ".tmp");
        try {
            Files.write(tmp, Json.write(outer).getBytes(StandardCharsets.UTF_8));
            restrictPermissions(tmp);
            try {
                Files.move(tmp, p, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException amnse) {
                // Rare (some network/temp filesystems): fall back to a plain
                // replace. Non-atomic, but still avoids a torn partial write
                // because the fully-written temp file is moved as a whole.
                Files.move(tmp, p, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            try { Files.deleteIfExists(tmp); } catch (IOException ignore) { /* best effort */ }
            throw e;
        }
    }

    // ---- filesystem helpers ------------------------------------------------

    // Create the cache dir (0700 on POSIX). Needed before the lock file can be
    // opened; mirrors the reference's _mkdir_private.
    private void ensureDir() throws IOException {
        Files.createDirectories(dir);
        try {
            if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
            }
        } catch (IOException | UnsupportedOperationException ignore) {
            // best effort (e.g. non-owner / Windows)
        }
    }

    // Owner-only (0600) permissions on POSIX filesystems; no-op elsewhere.
    private static void restrictPermissions(Path p) {
        try {
            if (p.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-------"));
            }
        } catch (IOException | UnsupportedOperationException ignore) {
            // best effort
        }
    }

    // ---- small helpers ----
    static double asDouble(Object o, double def) { return (o instanceof Number) ? ((Number) o).doubleValue() : def; }
    static long asLong(Object o, long def) { return (o instanceof Number) ? ((Number) o).longValue() : def; }

    @SuppressWarnings("unchecked")
    static List<String> asStrList(Object o) {
        if (!(o instanceof List)) return List.of();
        List<String> out = new java.util.ArrayList<>();
        for (Object x : (List<Object>) o) if (x instanceof String) out.add((String) x);
        return out;
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a.length() != b.length()) return false;
        int r = 0;
        for (int i = 0; i < a.length(); i++) r |= a.charAt(i) ^ b.charAt(i);
        return r == 0;
    }
}
