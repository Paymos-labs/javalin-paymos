package io.paymos.javalin;

import io.javalin.http.Context;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * Typed Javalin {@link Context} attribute accessors for verified Paymos webhooks attached by
 * {@link PaymosWebhookPlugin}.
 */
public final class PaymosWebhookContext {

    /** Javalin Context attribute key storing the verified {@link PaymosWebhookEvent}. */
    public static final String ATTR_EVENT = "io.paymos.javalin.webhook.event";

    /** Javalin Context attribute key storing the exact verified raw payload bytes. */
    public static final String ATTR_RAW_BODY = "io.paymos.javalin.webhook.rawBody";

    /** Javalin Context attribute key storing the {@link PaymosWebhookVerifier.VerificationResult}. */
    public static final String ATTR_VERIFICATION = "io.paymos.javalin.webhook.verification";

    /** Javalin Context attribute key storing the duplicate-delivery boolean flag. */
    public static final String ATTR_DUPLICATE = "io.paymos.javalin.webhook.duplicate";

    static final String ATTR_REPLAY_GUARD = "io.paymos.javalin.webhook.replayGuard";

    private PaymosWebhookContext() {
    }

    /**
     * Returns the verified {@link PaymosWebhookEvent} attached to {@code ctx}, failing closed with
     * {@link IllegalStateException} if no verified event is present.
     */
    public static PaymosWebhookEvent getEvent(Context ctx) {
        return findEvent(ctx).orElseThrow(() -> new IllegalStateException(
                "No verified PaymosWebhookEvent is attached to this Javalin Context."));
    }

    /** Returns the verified {@link PaymosWebhookEvent} attached to {@code ctx}, if present. */
    public static Optional<PaymosWebhookEvent> findEvent(Context ctx) {
        Objects.requireNonNull(ctx, "ctx");
        Object attr = ctx.attribute(ATTR_EVENT);
        return attr instanceof PaymosWebhookEvent ev ? Optional.of(ev) : Optional.empty();
    }

    /**
     * Returns a defensive copy of the exact verified raw payload bytes attached to {@code ctx},
     * failing closed if no verified body is present.
     */
    public static byte[] getRawBody(Context ctx) {
        return findRawBody(ctx).orElseThrow(() -> new IllegalStateException(
                "No verified Paymos webhook raw body is attached to this Javalin Context."));
    }

    /** Returns a defensive copy of the exact verified raw payload bytes attached to {@code ctx}, if present. */
    public static Optional<byte[]> findRawBody(Context ctx) {
        Objects.requireNonNull(ctx, "ctx");
        Object attr = ctx.attribute(ATTR_RAW_BODY);
        if (attr instanceof byte[] bytes) {
            return Optional.of(Arrays.copyOf(bytes, bytes.length));
        }
        return Optional.empty();
    }

    /** Returns the {@link PaymosWebhookVerifier.VerificationResult} attached to {@code ctx}, if present. */
    public static Optional<PaymosWebhookVerifier.VerificationResult> findVerification(Context ctx) {
        Objects.requireNonNull(ctx, "ctx");
        Object attr = ctx.attribute(ATTR_VERIFICATION);
        return attr instanceof PaymosWebhookVerifier.VerificationResult res ? Optional.of(res) : Optional.empty();
    }

    /** Returns {@code true} iff this verified webhook delivery was flagged as a replay duplicate. */
    public static boolean isDuplicate(Context ctx) {
        Objects.requireNonNull(ctx, "ctx");
        Object attr = ctx.attribute(ATTR_DUPLICATE);
        return Boolean.TRUE.equals(attr);
    }
}
