# javalin-paymos

Official zero-bloat **Javalin 6+** plugin (`io.paymos:javalin-paymos`) for [Paymos](https://paymos.io) — a custodial crypto payment processor with unified double-entry merchant balances per asset. Accept **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 mainnet deposit networks** (11 withdrawal and Payment Channel networks; `NEAR` and `SUI` are deposit-only) with invoicing in **45 ISO 4217 fiat currencies**, a **1.0%** standard incoming processing fee (down to **0.3%** on request for high-volume merchants), **0% Paymos withdrawal commission** (disclosed subsidised network fee only), and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.

## Features

- **Native Javalin 6 `Plugin<PaymosPluginConfig>` (`PaymosWebhookPlugin`)** — runs at `PluginPriority.EARLY` and mounts its `before` verifier during `onInitialize` (ahead of user `config.router.mount(r -> r.before(...))` handlers), plus optional route wrapper `plugin.wrap(...)`, with zero extra runtime dependencies beyond Javalin 6.
- **Anti-smuggling webhook path matching** — canonicalizes raw request URIs and servlet paths across percent-decoding passes, dot segments, matrix parameters (`;`), multi-slashes, backslashes, and trailing slashes so obfuscated paths can never bypass webhook verification.
- **Streaming 1 MiB body cap before buffering & replayable request body** — enforces `maxBodyBytes` (default `1_048_576`, upper cap `10 MiB`) directly on the servlet `InputStream`, rejecting oversized, duplicate, comma-separated, or zero-padded `Content-Length`, empty/invalid `Transfer-Encoding`, `X-HTTP-Method-Override` bypasses, and `Content-Length` + `Transfer-Encoding` conflicts before buffering; wraps the base request so downstream handlers can still read `ctx.body()` / `ctx.bodyAsBytes()` alongside `PaymosWebhookContext`.
- **Zero secret-presence or timing oracle** — validates body cap (`413`), `Content-Encoding` (`415` on non-identity), `X-Webhook-Signature` syntax (`t={unix},v1={64-lower-hex}`, `t > 0`), and timestamp skew (`0..86400s`, allowing `0`) before checking secrets; runs constant-work dummy HMAC on missing/invalid secrets; evaluates every `(secret, v1)` pair in constant time with zero early exit (supporting rotated `whsec_*` secrets).
- **Typed `Context` attributes & ownership-guarded replay protection** — access verified `PaymosWebhookEvent` and raw bytes via `PaymosWebhookContext.getEvent(ctx)` / `PaymosWebhookContext.getRawBody(ctx)`; built-in `InMemoryPaymosReplayStore` with bounded TTL/capacity eviction, per-claim ownership tokens, fail-closed blank `event_id` handling, and automatic rollback on downstream exceptions (including mapped `< 500` exceptions), HTTP `5xx`, skipped `AFTER` handlers, and async `ctx.future(...)` failures or timeouts.
- **Strict RFC 9457 Problem Details** — emits `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and sanitized fields (`PaymosProblemDetails`).
- **Merchant API request signer & catalog** — `PaymosRequestSigner` signs `Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp` requests locked to `https://api.paymos.io` (both Production and Sandbox share the single API host, selected by `pk_live_*`/`rk_live_*` vs `pk_test_*`/`rk_test_*`), with RFC 3986 encode-before-sort query canonicalization, 6-pass route/role/environment checks, Hosted Checkout URL allowlist (`PaymosCheckoutUrlValidator`), canonical Paymos catalog (`PaymosCatalog`), and strictly `O(N)` fail-closed secret redactor (`PaymosRedactor`).

## Requirements

- Java 17 or Java 21
- Javalin `6.x` (tested against `6.7.0`)

## Installation

### Maven

```xml
<dependency>
  <groupId>io.paymos</groupId>
  <artifactId>javalin-paymos</artifactId>
  <version>1.0.0</version>
</dependency>
```

### Gradle (Kotlin DSL)

```kotlin
implementation("io.paymos:javalin-paymos:1.0.0")
```

## Quick Start

### 1. Register `PaymosWebhookPlugin` in Javalin 6

```java
import io.javalin.Javalin;
import io.paymos.javalin.PaymosWebhookContext;
import io.paymos.javalin.PaymosWebhookEvent;
import io.paymos.javalin.PaymosWebhookPlugin;

public final class WebhookServer {
    public static void main(String[] args) {
        Javalin app = Javalin.create(config -> {
            // Optional: set config.http.maxRequestSize >= maxBodyBytes if downstream handlers call ctx.body()
            // on payloads up to the full 1 MiB webhook limit (Javalin's default maxRequestSize is 1_000_000L).
            config.http.maxRequestSize = 1_048_576L;
            config.registerPlugin(new PaymosWebhookPlugin(paymos -> {
                paymos.webhookSecret(System.getenv("PAYMOS_WEBHOOK_SECRET"));
                paymos.previousWebhookSecret(System.getenv("PAYMOS_WEBHOOK_SECRET_PREVIOUS"));
                paymos.path("/api/webhooks/paymos");
                paymos.toleranceSeconds(300);
                paymos.maxBodyBytes(1_048_576); // 1 MiB default, up to 10 MiB
            }));
        });

        app.post("/api/webhooks/paymos", ctx -> {
            PaymosWebhookEvent event = PaymosWebhookContext.getEvent(ctx);
            if (event.duplicate()) {
                ctx.status(200).result("already processed");
                return;
            }
            if ("invoice.paid".equals(event.eventType())) {
                String invoiceId = event.dataString("invoice_id");
                // Fulfill order idempotently using event.eventId() and invoiceId
            }
            ctx.status(200).result("ok");
        });

        app.start(8080);
    }
}
```

Downstream handlers can read both `PaymosWebhookContext.getEvent(ctx)` / `PaymosWebhookContext.getRawBody(ctx)` and Javalin's `ctx.body()` / `ctx.bodyAsBytes()` (remember to set `config.http.maxRequestSize >= maxBodyBytes` when calling `ctx.body()` on payloads above Javalin's `1_000_000L` default). You can also wrap individual or parameterized routes directly with `plugin.wrap((ctx, event) -> ...)` for typed event injection and guaranteed replay-store rollback.

### 2. Sign Paymos Merchant API Requests

Production and Sandbox share the single API host `https://api.paymos.io`. Environment selection is determined exclusively by the API key prefix (`pk_live_*` / `rk_live_*` for Production, `pk_test_*` / `rk_test_*` for Sandbox).

```java
import io.paymos.javalin.PaymosCheckoutUrlValidator;
import io.paymos.javalin.PaymosRequestSigner;
import java.time.Instant;
import java.util.Map;

PaymosRequestSigner.SignedRequest signed = PaymosRequestSigner.signRequest(
        System.getenv("PAYMOS_API_KEY"),    // pk_test_* or pk_live_*
        System.getenv("PAYMOS_API_SECRET"), // sk_test_* or sk_live_*
        "POST",
        "/v1/invoices",
        Map.of(),
        "{\"project_id\":\"prj_1\",\"amount\":\"25.00\",\"currency\":\"USD\"}",
        Instant.now().getEpochSecond()
);

// Send to https://api.paymos.io/v1/invoices with signed.headers():
//   Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}
//   X-Request-Timestamp: {unix_seconds}

// Validate payment_url returned by Paymos before redirecting payers:
boolean safe = PaymosCheckoutUrlValidator.isValidCheckoutUrl("https://checkout.paymos.io/invoice/inv_123");
```

### 3. Redact Secrets in Application Logs

```java
import io.paymos.javalin.PaymosRedactor;

String safeLog = PaymosRedactor.sanitizeForDisplay(rawUpstreamMessage, apiSecret, webhookSecret);
```

## Documentation & Resources

- [Paymos Overview](https://paymos.io/docs/overview)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Server SDKs & Plugins](https://paymos.io/docs/server-sdks)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)

## Support & License

- Maintainer: Alex Volkov (`alex@paymos.io`) — Paymos Labs (`support@paymos.io`)
- Security disclosures: `security@paymos.io` (see [SECURITY.md](SECURITY.md))
- License: [MIT](LICENSE)
