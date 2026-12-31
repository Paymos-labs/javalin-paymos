# Changelog

All notable changes to `io.paymos:javalin-paymos` are documented in this file.

## [Unreleased]

## [1.0.2] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-19

### Added
- Javalin 6+ `Plugin<PaymosPluginConfig>` (`PaymosWebhookPlugin`) with fail-closed `before`/`after` lifecycle hooks and composable route wrapper (`wrap(...)`).
- Anti-smuggling webhook path canonicalization (`PaymosPathMatcher`) covering decoded, dot-segment, trailing-slash, matrix-parameter, and percent-encoded variants.
- Streaming body size limit (`1 MiB` default, `10 MiB` upper cap) enforced before buffering, strict `Content-Length` / `Transfer-Encoding` framing checks, and non-identity `Content-Encoding` (`415`) rejection.
- Constant-time `X-Webhook-Signature` verification (`PaymosWebhookVerifier`) with primary + rotated `whsec_*` support, zero secret-presence or timing oracle, and strict UTF-8 / RFC 8259 JSON envelope parsing with `BigDecimal` exponent DoS guards (`PaymosJson`).
- Typed Javalin `Context` accessors (`PaymosWebhookContext`) and pluggable `PaymosReplayStore` (`InMemoryPaymosReplayStore` with bounded TTL/capacity eviction, fail-closed blank `eventId` rejection, and automatic rollback on downstream exceptions or HTTP 5xx).
- Strict RFC 9457 `ProblemDetails` model, parser, serializer, and Javalin response writer (`PaymosProblemDetails`).
- Paymos Merchant API HMAC-SHA256 request signer (`PaymosRequestSigner`) locked to `https://api.paymos.io` (with explicit loopback opt-in only), RFC 3986 encode-before-sort query canonicalizer, 6-pass route/role/environment enforcement, Hosted Checkout URL allowlist (`PaymosCheckoutUrlValidator`), canonical Paymos catalog (`PaymosCatalog`), and linear-time `O(N)` fail-closed secret redactor (`PaymosRedactor`).
- Pinned Paymos conformance vector suite (`contract.json`, 20/20 signing and webhook vectors).
