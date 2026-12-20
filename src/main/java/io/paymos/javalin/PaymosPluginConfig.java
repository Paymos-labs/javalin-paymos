package io.paymos.javalin;

import io.javalin.http.Context;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.LongSupplier;

/**
 * Configuration object for {@link PaymosWebhookPlugin} (Javalin 6 {@code Plugin<PaymosPluginConfig>}).
 */
public final class PaymosPluginConfig {

    private String webhookSecret;
    private String previousWebhookSecret;
    private Function<Context, List<String>> secretResolver;
    private List<String> webhookPaths = new ArrayList<>(List.of("/webhooks/paymos"));
    private long toleranceSeconds = PaymosCatalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
    private int maxBodyBytes = PaymosCatalog.DEFAULT_MAX_WEBHOOK_BODY_BYTES;
    private boolean requireKnownEventType = false;
    private PaymosReplayStore replayStore = new InMemoryPaymosReplayStore();
    private boolean rejectDuplicates = false;
    private LongSupplier clockSeconds = () -> Instant.now().getEpochSecond();

    /** Sets the primary Paymos webhook signing secret ({@code whsec_*}). */
    public PaymosPluginConfig webhookSecret(String webhookSecret) {
        this.webhookSecret = webhookSecret;
        return this;
    }

    /** Sets an optional rotated previous Paymos webhook signing secret ({@code whsec_*}). */
    public PaymosPluginConfig previousWebhookSecret(String previousWebhookSecret) {
        this.previousWebhookSecret = previousWebhookSecret;
        return this;
    }

    /**
     * Sets an optional per-request secret resolver (for multi-tenant Javalin apps).
     * Returning {@code null} or an empty list fails closed via constant-work dummy HMAC + HTTP 401.
     */
    public PaymosPluginConfig secretResolver(Function<Context, List<String>> secretResolver) {
        this.secretResolver = secretResolver;
        return this;
    }

    /** Configures a single protected webhook path (replaces the default {@code /webhooks/paymos}). */
    public PaymosPluginConfig path(String path) {
        if (path == null) {
            throw new IllegalArgumentException("Webhook path must not be null.");
        }
        this.webhookPaths = new ArrayList<>(List.of(path));
        return this;
    }

    /** Configures one or more protected webhook paths (rejects {@code null} elements eagerly). */
    public PaymosPluginConfig paths(String... paths) {
        if (paths == null || paths.length == 0) {
            throw new IllegalArgumentException("At least one webhook path must be provided.");
        }
        List<String> copy = new ArrayList<>(paths.length);
        for (String p : paths) {
            if (p == null) {
                throw new IllegalArgumentException("Webhook path entries must not be null.");
            }
            copy.add(p);
        }
        this.webhookPaths = copy;
        return this;
    }

    /** Configures one or more protected webhook paths (rejects {@code null} elements eagerly). */
    public PaymosPluginConfig paths(Collection<String> paths) {
        if (paths == null || paths.isEmpty()) {
            throw new IllegalArgumentException("At least one webhook path must be provided.");
        }
        List<String> copy = new ArrayList<>(paths.size());
        for (String p : paths) {
            if (p == null) {
                throw new IllegalArgumentException("Webhook path entries must not be null.");
            }
            copy.add(p);
        }
        this.webhookPaths = copy;
        return this;
    }

    /** Sets the allowed webhook timestamp skew window in seconds ({@code 0..86400}, default {@code 300}). */
    public PaymosPluginConfig toleranceSeconds(long toleranceSeconds) {
        this.toleranceSeconds = toleranceSeconds;
        return this;
    }

    /** Sets the streaming body byte ceiling ({@code 1..10 MiB}, default {@code 1_048_576}). */
    public PaymosPluginConfig maxBodyBytes(int maxBodyBytes) {
        this.maxBodyBytes = maxBodyBytes;
        return this;
    }

    /** When {@code true}, rejects verified envelopes whose {@code event_type} is not in the 18 canonical Paymos events. */
    public PaymosPluginConfig requireKnownEventType(boolean requireKnownEventType) {
        this.requireKnownEventType = requireKnownEventType;
        return this;
    }

    /** Sets the replay protection store (default {@link InMemoryPaymosReplayStore}; pass {@link NoopPaymosReplayStore#INSTANCE} or {@code null} to disable). */
    public PaymosPluginConfig replayStore(PaymosReplayStore replayStore) {
        this.replayStore = replayStore;
        return this;
    }

    /**
     * Controls duplicate {@code event_id} behavior when a replay store is active:
     * {@code false} (default) delivers the event with {@code event.duplicate() == true} so handlers
     * can return {@code 200 OK} idempotently; {@code true} rejects duplicates with RFC 9457 {@code 409 Conflict}.
     */
    public PaymosPluginConfig rejectDuplicates(boolean rejectDuplicates) {
        this.rejectDuplicates = rejectDuplicates;
        return this;
    }

    /** Sets a custom UTC epoch-seconds clock supplier (useful for deterministic testing). */
    public PaymosPluginConfig clockSeconds(LongSupplier clockSeconds) {
        this.clockSeconds = Objects.requireNonNull(clockSeconds, "clockSeconds");
        return this;
    }

    public String webhookSecret() {
        return webhookSecret;
    }

    public String previousWebhookSecret() {
        return previousWebhookSecret;
    }

    public Function<Context, List<String>> secretResolver() {
        return secretResolver;
    }

    public List<String> webhookPaths() {
        return List.copyOf(webhookPaths);
    }

    public long toleranceSeconds() {
        return toleranceSeconds;
    }

    public int maxBodyBytes() {
        return maxBodyBytes;
    }

    public boolean requireKnownEventType() {
        return requireKnownEventType;
    }

    public PaymosReplayStore replayStore() {
        return replayStore;
    }

    public boolean rejectDuplicates() {
        return rejectDuplicates;
    }

    public LongSupplier clockSeconds() {
        return clockSeconds;
    }

    void validateStructural() {
        if (toleranceSeconds < PaymosCatalog.MIN_WEBHOOK_TOLERANCE_SECONDS
                || toleranceSeconds > PaymosCatalog.MAX_WEBHOOK_TOLERANCE_SECONDS) {
            throw new IllegalArgumentException(
                    "toleranceSeconds must be between "
                            + PaymosCatalog.MIN_WEBHOOK_TOLERANCE_SECONDS + " and "
                            + PaymosCatalog.MAX_WEBHOOK_TOLERANCE_SECONDS + ".");
        }
        if (maxBodyBytes < 1 || maxBodyBytes > PaymosCatalog.MAX_WEBHOOK_BODY_BYTES_UPPER_CAP) {
            throw new IllegalArgumentException(
                    "maxBodyBytes must be between 1 and "
                            + PaymosCatalog.MAX_WEBHOOK_BODY_BYTES_UPPER_CAP + " bytes.");
        }
        if (webhookPaths == null || webhookPaths.isEmpty()) {
            throw new IllegalArgumentException("At least one webhook path must be configured.");
        }
        for (String p : webhookPaths) {
            PaymosPathMatcher.normalizeConfiguredPath(p);
        }
        if (clockSeconds == null) {
            throw new IllegalArgumentException("clockSeconds must not be null.");
        }
    }
}
