# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io** rather than opening a public GitHub issue.

Include:
- Affected version of `io.paymos:javalin-paymos` and your Javalin / JVM versions.
- A minimal reproduction (headers, path, or payload sample) without live credentials.
- Expected versus observed behavior.

We acknowledge security reports within 2 business days and coordinate disclosure with reporters.

## Built-in Security Controls

- **Fail-closed path canonicalization:** Inspects raw request URIs and servlet paths across up to 6 percent-decoding passes, dot segments, matrix parameters (`;`), multi-slashes, and backslashes so obfuscated paths can never bypass webhook verification.
- **Streaming body ceiling before buffering:** Enforces `maxBodyBytes` (default `1 MiB`, hard upper cap `10 MiB`) directly on the servlet input stream while rejecting oversized, duplicate, comma-separated, zero-padded `Content-Length`, empty `Transfer-Encoding`, and `Content-Length` + `Transfer-Encoding` smuggling combinations.
- **Zero secret-presence or timing oracle:** Validates body size, `Content-Encoding` (`415` on non-identity), `X-Webhook-Signature` syntax (`t={unix},v1={64-lower-hex}`, `t > 0`), and timestamp skew (`0..86400s`, allowing `0`) before checking secrets; runs a constant-work dummy HMAC on missing or invalid secrets; compares every `(secret, v1)` pair with `MessageDigest.isEqual` without early exit.
- **Strict RFC 9457 Problem Details:** All plugin errors emit `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and sanitized fields with zero secret leakage.
- **O(N) secret redaction:** `PaymosRedactor` neutralizes raw, multi-pass percent/JSON/Unicode-escaped, and ANSI/control-spliced credentials in linear time.
