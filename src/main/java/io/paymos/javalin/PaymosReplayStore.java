package io.paymos.javalin;

import java.util.Optional;

/**
 * Pluggable deduplication / replay protection store for verified Paymos webhook {@code event_id}s.
 *
 * <p>Production clusters may back this interface with Redis ({@code SET NX EX} with a unique lease
 * value and Lua compare-and-delete on rollback) or a database unique constraint; single-node
 * services can use the built-in bounded {@link InMemoryPaymosReplayStore}.
 */
public interface PaymosReplayStore {

    /**
     * Atomically records {@code eventId} if not currently seen and unexpired.
     *
     * <p>Implementations MUST fail closed (throw {@link IllegalArgumentException}) when
     * {@code eventId} is {@code null} or blank.
     *
     * @return {@code true} if newly acquired (first delivery), {@code false} if duplicate delivery
     */
    boolean tryAcquire(String eventId);

    /**
     * Releases a previously acquired {@code eventId} unconditionally so Paymos webhook retries are
     * not suppressed after a downstream failure. Prefer {@link #tryAcquireLease(String)} and
     * {@link #release(String, String)} to prevent stale rollbacks from evicting a newer claim.
     */
    void release(String eventId);

    /** Returns {@code true} iff {@code eventId} is currently recorded and unexpired. */
    boolean hasSeen(String eventId);

    /**
     * Atomically claims {@code eventId} and returns a unique ownership token when newly acquired,
     * or {@link Optional#empty()} if already seen and unexpired.
     *
     * <p>The default delegates to {@link #tryAcquire(String)} for backwards compatibility with
     * custom implementations; built-in stores override this with per-acquisition unique tokens.
     */
    default Optional<String> tryAcquireLease(String eventId) {
        return tryAcquire(eventId) ? Optional.of("legacy-lease") : Optional.empty();
    }

    /**
     * Releases {@code eventId} ONLY if the currently stored entry matches {@code ownerToken},
     * preventing a delayed rollback from one request from deleting a newer request's claim.
     */
    default void release(String eventId, String ownerToken) {
        if (ownerToken != null && !ownerToken.isEmpty()) {
            release(eventId);
        }
    }
}
