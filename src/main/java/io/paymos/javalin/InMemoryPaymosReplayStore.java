package io.paymos.javalin;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.DoubleSupplier;

/**
 * Thread-safe bounded TTL + capacity replay protection store for verified Paymos webhook
 * {@code event_id}s with per-claim ownership tokens.
 *
 * <p>Uses strict insertion order ({@code accessOrder = false}) so replaying an older
 * {@code event_id} never refreshes its eviction position or evicts newer unexpired events.
 * Ownership-token-guarded {@link #release(String, String)} ensures a delayed rollback from an
 * earlier request can never delete a newer request's claim. Fails closed with
 * {@link IllegalArgumentException} on {@code null} or blank {@code eventId}, and with
 * {@link IllegalStateException} if a custom clock returns a non-finite value.
 */
public final class InMemoryPaymosReplayStore implements PaymosReplayStore {

    /** Default maximum cached {@code event_id} entries. */
    public static final int DEFAULT_MAX_ENTRIES = 10_000;

    /** Default replay TTL in seconds (24 hours). */
    public static final long DEFAULT_TTL_SECONDS = 86_400L;

    private record Entry(double acquiredAtSeconds, String ownerToken) {
    }

    private final int maxEntries;
    private final long ttlSeconds;
    private final DoubleSupplier clockSeconds;
    private final LinkedHashMap<String, Entry> entries = new LinkedHashMap<>(16, 0.75f, false);
    private long nextTokenSeq = 0L;

    /** Creates an in-memory replay store with default bounds ({@value #DEFAULT_MAX_ENTRIES} entries, 24h TTL). */
    public InMemoryPaymosReplayStore() {
        this(DEFAULT_MAX_ENTRIES, DEFAULT_TTL_SECONDS, () -> System.nanoTime() / 1_000_000_000.0d);
    }

    /** Creates an in-memory replay store with explicit capacity and TTL bounds. */
    public InMemoryPaymosReplayStore(int maxEntries, long ttlSeconds) {
        this(maxEntries, ttlSeconds, () -> System.nanoTime() / 1_000_000_000.0d);
    }

    /** Creates an in-memory replay store with an explicit monotonic clock (useful for deterministic tests). */
    public InMemoryPaymosReplayStore(int maxEntries, long ttlSeconds, DoubleSupplier clockSeconds) {
        if (maxEntries < 1) {
            throw new IllegalArgumentException("maxEntries must be >= 1.");
        }
        if (ttlSeconds < 1L) {
            throw new IllegalArgumentException("ttlSeconds must be >= 1.");
        }
        this.maxEntries = maxEntries;
        this.ttlSeconds = ttlSeconds;
        this.clockSeconds = Objects.requireNonNull(clockSeconds, "clockSeconds");
    }

    public int maxEntries() {
        return maxEntries;
    }

    public long ttlSeconds() {
        return ttlSeconds;
    }

    @Override
    public boolean tryAcquire(String eventId) {
        return tryAcquireLease(eventId).isPresent();
    }

    @Override
    public Optional<String> tryAcquireLease(String eventId) {
        if (eventId == null || eventId.isBlank()) {
            throw new IllegalArgumentException("eventId must be a non-blank string.");
        }
        synchronized (this) {
            double now = readClockSeconds();
            evictExpiredLocked(now);
            Entry existing = entries.get(eventId);
            if (existing != null && (now - existing.acquiredAtSeconds()) < (double) ttlSeconds) {
                return Optional.empty();
            }
            if (existing != null) {
                entries.remove(eventId);
            }
            String ownerToken = Long.toHexString(++nextTokenSeq)
                    + ":" + Long.toHexString(ThreadLocalRandom.current().nextLong());
            entries.put(eventId, new Entry(now, ownerToken));
            while (entries.size() > maxEntries) {
                Iterator<Map.Entry<String, Entry>> it = entries.entrySet().iterator();
                if (it.hasNext()) {
                    it.next();
                    it.remove();
                }
            }
            return Optional.of(ownerToken);
        }
    }

    @Override
    public void release(String eventId) {
        if (eventId == null || eventId.isBlank()) {
            return;
        }
        synchronized (this) {
            entries.remove(eventId);
        }
    }

    @Override
    public void release(String eventId, String ownerToken) {
        if (eventId == null || eventId.isBlank() || ownerToken == null || ownerToken.isEmpty()) {
            return;
        }
        synchronized (this) {
            Entry existing = entries.get(eventId);
            if (existing != null && existing.ownerToken().equals(ownerToken)) {
                entries.remove(eventId);
            }
        }
    }

    @Override
    public boolean hasSeen(String eventId) {
        if (eventId == null || eventId.isBlank()) {
            return false;
        }
        synchronized (this) {
            double now = readClockSeconds();
            evictExpiredLocked(now);
            Entry entry = entries.get(eventId);
            if (entry == null) {
                return false;
            }
            if ((now - entry.acquiredAtSeconds()) >= (double) ttlSeconds) {
                entries.remove(eventId);
                return false;
            }
            return true;
        }
    }

    /** Returns the current count of live unexpired entries in the replay cache. */
    public int size() {
        synchronized (this) {
            evictExpiredLocked(readClockSeconds());
            return entries.size();
        }
    }

    private double readClockSeconds() {
        double now = clockSeconds.getAsDouble();
        if (!Double.isFinite(now)) {
            throw new IllegalStateException("Replay store clock returned a non-finite timestamp.");
        }
        return now;
    }

    private void evictExpiredLocked(double now) {
        double cutoff = now - (double) ttlSeconds;
        Iterator<Map.Entry<String, Entry>> it = entries.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Entry> entry = it.next();
            if (entry.getValue().acquiredAtSeconds() <= cutoff) {
                it.remove();
            } else {
                break;
            }
        }
    }
}
