package io.paymos.javalin;

import java.util.Optional;

/**
 * Disabled replay store that treats every verified webhook delivery as non-duplicate while still
 * failing closed on {@code null} or blank {@code event_id}s.
 */
public final class NoopPaymosReplayStore implements PaymosReplayStore {

    /** Shared stateless singleton instance. */
    public static final NoopPaymosReplayStore INSTANCE = new NoopPaymosReplayStore();

    private NoopPaymosReplayStore() {
    }

    @Override
    public boolean tryAcquire(String eventId) {
        if (eventId == null || eventId.isBlank()) {
            throw new IllegalArgumentException("eventId must be a non-blank string.");
        }
        return true;
    }

    @Override
    public Optional<String> tryAcquireLease(String eventId) {
        if (eventId == null || eventId.isBlank()) {
            throw new IllegalArgumentException("eventId must be a non-blank string.");
        }
        return Optional.of("noop");
    }

    @Override
    public void release(String eventId) {
        // No-op
    }

    @Override
    public void release(String eventId, String ownerToken) {
        // No-op
    }

    @Override
    public boolean hasSeen(String eventId) {
        return false;
    }
}
