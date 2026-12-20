package io.paymos.javalin;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Immutable verified Paymos webhook event envelope attached to Javalin {@link io.javalin.http.Context}
 * attributes after constant-time {@code X-Webhook-Signature} verification and strict RFC 8259
 * payload validation.
 *
 * <p>Preserves JSON {@code null} property values inside {@link #data()} (such as
 * {@code "external_order_id": null} or {@code "tx_hash": null}) while rejecting {@code null} keys.
 */
public record PaymosWebhookEvent(
        String eventId,
        String eventType,
        int version,
        long occurredAt,
        Map<String, Object> data,
        String rawJson,
        long signatureTimestamp,
        boolean duplicate
) {
    public PaymosWebhookEvent {
        Objects.requireNonNull(eventId, "eventId");
        Objects.requireNonNull(eventType, "eventType");
        Objects.requireNonNull(data, "data");
        Objects.requireNonNull(rawJson, "rawJson");
        Map<String, Object> copy = new LinkedHashMap<>(data.size());
        for (Map.Entry<String, Object> entry : data.entrySet()) {
            String key = Objects.requireNonNull(entry.getKey(), "Webhook event data key must not be null.");
            copy.put(key, entry.getValue());
        }
        data = Collections.unmodifiableMap(copy);
    }

    /** Returns a copy of this event with the {@link #duplicate()} flag updated. */
    public PaymosWebhookEvent withDuplicate(boolean isDuplicate) {
        if (this.duplicate == isDuplicate) {
            return this;
        }
        return new PaymosWebhookEvent(
                eventId, eventType, version, occurredAt, data, rawJson, signatureTimestamp, isDuplicate);
    }

    /** Returns the typed {@link PaymosCatalog.WebhookEventType} if {@link #eventType()} is a canonical Paymos event. */
    public Optional<PaymosCatalog.WebhookEventType> knownEventType() {
        return PaymosCatalog.WebhookEventType.fromWireValue(eventType);
    }

    /** Extracts a top-level String field from {@link #data()}, or {@code null} if absent or non-string. */
    public String dataString(String key) {
        return PaymosJson.getString(data, key).orElse(null);
    }

    /** Extracts a top-level nested object map from {@link #data()}, if present. */
    public Optional<Map<String, Object>> dataObject(String key) {
        return PaymosJson.getObject(data, key);
    }
}
