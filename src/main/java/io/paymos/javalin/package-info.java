/**
 * Official Javalin 6+ plugin for the Paymos Merchant API and webhooks.
 *
 * <p>Provides fail-closed constant-time {@code X-Webhook-Signature} verification with streaming
 * body-size enforcement, anti-smuggling path canonicalization, bounded replay protection with
 * automatic rollback, strict RFC 9457 Problem Details responses, Merchant API HMAC-SHA256 request
 * signing, Hosted Checkout URL validation, canonical asset/network/fiat catalogs, and strictly
 * {@code O(N)} secret redaction.
 */
package io.paymos.javalin;
