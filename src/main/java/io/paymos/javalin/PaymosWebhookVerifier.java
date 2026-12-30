package io.paymos.javalin;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Fail-closed constant-time verifier, HTTP framing/header inspector, and test-header generator for
 * Paymos {@code X-Webhook-Signature} headers ({@code t={unix},v1={64-lower-hex}[,v1=...]},
 * HMAC-SHA256 over {@code {t}.{raw_utf8_body}}).
 *
 * <p>Zero secret-presence or timing oracle guarantees:
 * <ol>
 *   <li>Body size ceiling ({@code 1 MiB} default, {@code 10 MiB} upper cap), replay tolerance
 *       ({@code 0..86400s}, explicitly allowing {@code 0}), {@code X-Webhook-Signature} syntax
 *       ({@code t > 0}, 64-char lowercase hex), and timestamp skew are ALL validated BEFORE
 *       inspecting whether any signing secret is configured or valid.</li>
 *   <li>If the signing secret is missing or invalid, a constant-work dummy HMAC-SHA256 and
 *       {@link MessageDigest#isEqual(byte[], byte[])} comparison over every {@code v1} digest
 *       still executes before failing closed ({@code valid = false}, never accepting the dummy key).</li>
 *   <li>Every {@code (secret, v1)} pair is evaluated using {@link MessageDigest#isEqual(byte[], byte[])}
 *       with bitwise {@code |} and {@code &} and ZERO early exit.</li>
 * </ol>
 */
public final class PaymosWebhookVerifier {

    /** Maximum accepted {@code v1=} signature entries per header. */
    public static final int MAX_V1_SIGNATURES = 16;

    /** Maximum accepted candidate signing secrets per verification call. */
    public static final int MAX_SECRETS = 16;

    /** Maximum accepted {@code X-Webhook-Signature} header size in UTF-8 bytes. */
    public static final int MAX_HEADER_BYTES = PaymosCatalog.MAX_WEBHOOK_HEADER_BYTES;

    /** Default maximum accepted raw webhook payload size in bytes (1 MiB). */
    public static final int DEFAULT_MAX_PAYLOAD_BYTES = PaymosCatalog.DEFAULT_MAX_WEBHOOK_BODY_BYTES;

    /** Hard upper cap for configurable webhook payload size in bytes (10 MiB). */
    public static final int MAX_PAYLOAD_BYTES_UPPER_CAP = PaymosCatalog.MAX_WEBHOOK_BODY_BYTES_UPPER_CAP;

    /** Maximum allowed JSON nesting depth for webhook event payloads. */
    public static final int MAX_JSON_DEPTH = PaymosJson.DEFAULT_MAX_DEPTH;

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWER_HEX = HexFormat.of();
    private static final String CANONICAL_HEADER_LOWER =
            PaymosCatalog.WEBHOOK_SIGNATURE_HEADER.toLowerCase(Locale.ROOT);

    private static final Pattern RFC9110_HEADER_NAME_PATTERN =
            Pattern.compile("\\A[A-Za-z0-9!#$%&'*+\\-.^_`|~]+\\z");
    private static final Pattern HEADER_VALUE_FORBIDDEN_PATTERN =
            Pattern.compile("[\\x00-\\x08\\x0a-\\x1f\\x7f-\\x9f]");
    private static final Pattern ASCII_DIGITS_PATTERN = Pattern.compile("\\A[0-9]+\\z");

    private static final byte[] DUMMY_TIMING_KEY_BYTES =
            "paymos-constant-work-timing-pad-00".getBytes(StandardCharsets.UTF_8);

    private static final String ALIAS_VENDOR = "paymos";
    private static final Set<String> FORBIDDEN_SIGNATURE_ALIASES = Set.of(
            "x-" + ALIAS_VENDOR + "-signature",
            "x-" + ALIAS_VENDOR + "-webhook",
            "x-" + ALIAS_VENDOR + "-webhook-signature",
            ALIAS_VENDOR + "-signature",
            "x-signature",
            "x-hub-signature",
            "x-hub-signature-256"
    );

    private PaymosWebhookVerifier() {
    }

    /** Specific fail-closed reason a webhook verification or HTTP header check failed. */
    public enum FailureReason {
        PAYLOAD_TOO_LARGE,
        INVALID_PAYLOAD,
        INVALID_TOLERANCE,
        INVALID_CLOCK,
        INVALID_HEADER_NAME,
        INVALID_HEADER_VALUE,
        INVALID_CONTENT_LENGTH,
        DUPLICATE_CONTENT_LENGTH,
        INVALID_TRANSFER_ENCODING,
        UNSUPPORTED_CONTENT_ENCODING,
        FORBIDDEN_HEADER_ALIAS,
        DUPLICATE_SIGNATURE_HEADER,
        MISSING_SIGNATURE,
        MALFORMED_HEADER,
        TIMESTAMP_SKEW,
        INVALID_SECRET,
        SIGNATURE_MISMATCH,
        INVALID_ENVELOPE
    }

    /** Parsed Paymos {@code X-Webhook-Signature} header. */
    public record ParsedHeader(long timestamp, String timestampStr, List<byte[]> digests) {
        public ParsedHeader {
            digests = List.copyOf(digests);
        }
    }

    /** Result of pre-body HTTP header framing and signature-header inspection. */
    public record HeaderInspection(
            boolean valid,
            FailureReason failureReason,
            String signatureHeader,
            Long declaredContentLength
    ) {
        public static HeaderInspection ok(String signatureHeader, Long declaredContentLength) {
            return new HeaderInspection(true, null, signatureHeader, declaredContentLength);
        }

        public static HeaderInspection fail(FailureReason reason) {
            return new HeaderInspection(false, reason, null, null);
        }
    }

    /** Structured outcome of verifying a Paymos {@code X-Webhook-Signature} header and raw body. */
    public record VerificationResult(
            boolean valid,
            FailureReason reason,
            String message,
            Long timestamp,
            Integer matchedSecretIndex,
            Integer matchedSignatureIndex,
            int signatureCount,
            Long skewSeconds,
            PaymosWebhookEvent event
    ) {
        public static VerificationResult fail(
                FailureReason reason,
                String message,
                Long timestamp,
                int signatureCount,
                Long skewSeconds
        ) {
            return new VerificationResult(false, reason, message, timestamp, null, null, signatureCount, skewSeconds, null);
        }

        public static VerificationResult fail(FailureReason reason, String message) {
            return fail(reason, message, null, 0, null);
        }
    }

    /**
     * Verification outcome paired with the explicit environment ({@code is_test}) inferred from the
     * exact signing secret(s) that matched after secret-list normalization and deduplication
     * ({@code whsec_live_*} -> {@link Boolean#FALSE}, {@code whsec_test_*} -> {@link Boolean#TRUE},
     * generic unprefixed {@code whsec_*} or failed verification -> {@code null}), without exposing
     * raw secrets.
     *
     * @param result canonical 9-field verification result
     * @param matchedSecretIsTest explicit environment inferred from the matched signing secret, or
     *     {@code null} when generic, conflicted, or verification failed
     * @param environmentConflict {@code true} iff both an explicit {@code whsec_live_*} secret and
     *     an explicit {@code whsec_test_*} secret matched signatures in the same request
     */
    public record MatchedVerificationResult(
            VerificationResult result,
            Boolean matchedSecretIsTest,
            boolean environmentConflict
    ) {
        private static MatchedVerificationResult failed(VerificationResult failure) {
            return new MatchedVerificationResult(failure, null, false);
        }
    }

    private record NormalizedSecret(byte[] bytes, Boolean isTest) {
    }

    /**
     * Infers the explicit webhook environment ({@code data.is_test}) from a Paymos signing secret
     * prefix: {@code whsec_live_*} returns {@link Boolean#FALSE}, {@code whsec_test_*} returns
     * {@link Boolean#TRUE}, and generic unprefixed {@code whsec_*} (or invalid/null) returns
     * {@code null}.
     *
     * @param secret candidate webhook signing secret
     * @return {@code Boolean.FALSE} for live, {@code Boolean.TRUE} for sandbox/test, or {@code null}
     */
    public static Boolean inferWebhookSecretIsTest(String secret) {
        if (!PaymosRedactor.isValidWebhookSecret(secret)) {
            return null;
        }
        if (secret.startsWith("whsec_live_")) {
            return Boolean.FALSE;
        }
        if (secret.startsWith("whsec_test_")) {
            return Boolean.TRUE;
        }
        return null;
    }

    /** Returns {@code true} iff {@code name} is a valid RFC 9110 HTTP header token name. */
    public static boolean isValidRfc9110HeaderName(String name) {
        return name != null && !name.isEmpty() && name.length() <= 256
                && RFC9110_HEADER_NAME_PATTERN.matcher(name).matches();
    }

    /** Returns {@code true} iff {@code signatureHeader} strictly conforms to {@code t={unix},v1={64-lower-hex}[,v1=...]}. */
    public static boolean isValidSignatureHeaderSyntax(String signatureHeader) {
        return parseHeader(signatureHeader).isPresent();
    }

    /** Strictly parses {@code X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]}. */
    public static Optional<ParsedHeader> parseHeader(String header) {
        if (header == null || header.isEmpty()) {
            return Optional.empty();
        }
        if (header.length() > MAX_HEADER_BYTES
                || header.getBytes(StandardCharsets.UTF_8).length > MAX_HEADER_BYTES) {
            return Optional.empty();
        }
        if (PaymosRedactor.containsControlChar(header)
                || !PaymosCheckoutUrlValidator.isPrintableAsciiOnly(header)) {
            return Optional.empty();
        }

        String[] parts = header.split(",", -1);
        long timestamp = -1L;
        String timestampStr = "";
        int timestampCount = 0;
        List<byte[]> digests = new ArrayList<>();

        for (String part : parts) {
            if (part.isEmpty()) {
                return Optional.empty();
            }
            int eq = part.indexOf('=');
            if (eq < 1 || eq == part.length() - 1) {
                return Optional.empty();
            }
            String key = part.substring(0, eq);
            String value = part.substring(eq + 1);
            if (value.indexOf('=') >= 0) {
                return Optional.empty();
            }
            if ("t".equals(key)) {
                timestampCount++;
                if (timestampCount > 1 || !PaymosRequestSigner.isCanonicalPositiveTimestamp(value)) {
                    return Optional.empty();
                }
                timestamp = Long.parseLong(value);
                timestampStr = value;
            } else if ("v1".equals(key)) {
                if (digests.size() >= MAX_V1_SIGNATURES || !isSixtyFourLowerHex(value)) {
                    return Optional.empty();
                }
                digests.add(LOWER_HEX.parseHex(value));
            } else {
                return Optional.empty();
            }
        }

        if (timestamp <= 0L || timestampCount != 1 || digests.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(new ParsedHeader(timestamp, timestampStr, digests));
    }

    /**
     * Inspects raw HTTP request headers in strict non-oracle order before reading the body:
     * <ol>
     *   <li>RFC 9110 header name syntax and disallowed control/surrogate characters in values (400)</li>
     *   <li>Empty/blank {@code Transfer-Encoding} (400)</li>
     *   <li>Conflicting {@code Content-Length} + {@code Transfer-Encoding}, duplicate / comma-list /
     *       non-digit / zero-padded {@code Content-Length} (400), or oversized {@code Content-Length} (413)</li>
     *   <li>Non-identity {@code Content-Encoding} (comma-list-aware, ASCII OWS only) (415)</li>
     *   <li>Forbidden legacy/typo signature header aliases (400)</li>
     *   <li>Duplicate {@code X-Webhook-Signature} headers (400)</li>
     * </ol>
     */
    public static HeaderInspection inspectHttpHeaders(
            List<Map.Entry<String, String>> headers,
            int maxBodyBytes
    ) {
        if (maxBodyBytes < 1 || maxBodyBytes > MAX_PAYLOAD_BYTES_UPPER_CAP) {
            throw new IllegalArgumentException(
                    "maxBodyBytes must be between 1 and " + MAX_PAYLOAD_BYTES_UPPER_CAP + ".");
        }
        List<String> contentLengthValues = new ArrayList<>();
        List<String> transferEncodingValues = new ArrayList<>();
        List<String> contentEncodingValues = new ArrayList<>();
        List<String> signatureValues = new ArrayList<>();
        boolean hasForbiddenAlias = false;

        if (headers != null) {
            for (Map.Entry<String, String> entry : headers) {
                if (entry == null) {
                    return HeaderInspection.fail(FailureReason.INVALID_HEADER_NAME);
                }
                String name = entry.getKey();
                String value = entry.getValue();
                if (!isValidRfc9110HeaderName(name)) {
                    return HeaderInspection.fail(FailureReason.INVALID_HEADER_NAME);
                }
                if (value == null
                        || HEADER_VALUE_FORBIDDEN_PATTERN.matcher(value).find()
                        || PaymosRedactor.containsUnpairedSurrogate(value)) {
                    return HeaderInspection.fail(FailureReason.INVALID_HEADER_VALUE);
                }
                String lower = name.toLowerCase(Locale.ROOT);
                switch (lower) {
                    case "content-length" -> contentLengthValues.add(value);
                    case "transfer-encoding" -> transferEncodingValues.add(value);
                    case "content-encoding" -> contentEncodingValues.add(value);
                    default -> {
                        if (FORBIDDEN_SIGNATURE_ALIASES.contains(lower)) {
                            hasForbiddenAlias = true;
                        } else if (CANONICAL_HEADER_LOWER.equals(lower)) {
                            signatureValues.add(value);
                        }
                    }
                }
            }
        }

        // 1. Validate Transfer-Encoding tokens (reject empty, comma-only, NBSP, or non-RFC9110 tokens) -> 400.
        if (!transferEncodingValues.isEmpty()) {
            int validTokens = 0;
            for (String te : transferEncodingValues) {
                for (String part : te.split(",", -1)) {
                    String tok = trimAsciiOws(part);
                    if (!tok.isEmpty()) {
                        if (!isValidRfc9110HeaderName(tok)) {
                            return HeaderInspection.fail(FailureReason.INVALID_TRANSFER_ENCODING);
                        }
                        validTokens++;
                    }
                }
            }
            if (validTokens == 0) {
                return HeaderInspection.fail(FailureReason.INVALID_TRANSFER_ENCODING);
            }
        }

        // 2. Validate Content-Length & oversize BEFORE Content-Encoding and signature checks.
        Long declaredContentLength = null;
        if (!contentLengthValues.isEmpty()) {
            if (!transferEncodingValues.isEmpty()) {
                return HeaderInspection.fail(FailureReason.INVALID_CONTENT_LENGTH);
            }
            if (contentLengthValues.size() > 1) {
                return HeaderInspection.fail(FailureReason.DUPLICATE_CONTENT_LENGTH);
            }
            String rawCl = contentLengthValues.get(0);
            if (rawCl.indexOf(',') >= 0
                    || rawCl.isEmpty()
                    || !ASCII_DIGITS_PATTERN.matcher(rawCl).matches()) {
                return HeaderInspection.fail(FailureReason.INVALID_CONTENT_LENGTH);
            }
            if (rawCl.length() > 1 && rawCl.charAt(0) == '0') {
                return HeaderInspection.fail(FailureReason.INVALID_CONTENT_LENGTH);
            }
            if (rawCl.length() > 18) {
                return HeaderInspection.fail(FailureReason.PAYLOAD_TOO_LARGE);
            }
            long parsedCl = Long.parseLong(rawCl);
            if (parsedCl > (long) maxBodyBytes) {
                return HeaderInspection.fail(FailureReason.PAYLOAD_TOO_LARGE);
            }
            declaredContentLength = parsedCl;
        }

        // 3. Reject any non-identity Content-Encoding (case-insensitive, comma-list-aware, ASCII OWS only) -> 415.
        if (!contentEncodingValues.isEmpty() && hasNonIdentityContentEncoding(contentEncodingValues)) {
            return HeaderInspection.fail(FailureReason.UNSUPPORTED_CONTENT_ENCODING);
        }

        // 4. Reject legacy/aliased signature header -> 400.
        if (hasForbiddenAlias) {
            return HeaderInspection.fail(FailureReason.FORBIDDEN_HEADER_ALIAS);
        }

        // 5. Reject duplicate X-Webhook-Signature headers -> 400.
        if (signatureValues.size() > 1) {
            return HeaderInspection.fail(FailureReason.DUPLICATE_SIGNATURE_HEADER);
        }

        String sig = signatureValues.isEmpty() ? null : signatureValues.get(0);
        return HeaderInspection.ok(sig, declaredContentLength);
    }

    /** Returns {@code true} iff any {@code Content-Encoding} value contains a non-empty token other than {@code identity}. */
    public static boolean hasNonIdentityContentEncoding(List<String> values) {
        if (values == null || values.isEmpty()) {
            return false;
        }
        for (String raw : values) {
            if (raw == null) {
                continue;
            }
            for (String part : raw.split(",", -1)) {
                String tok = trimAsciiOws(part).toLowerCase(Locale.ROOT);
                if (!tok.isEmpty() && !"identity".equals(tok)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Verifies a webhook using a single secret, current UTC clock, 300s tolerance, and 1 MiB body cap. */
    public static VerificationResult verify(String secret, String signatureHeader, byte[] rawBody) {
        return verify(
                secret,
                null,
                signatureHeader,
                rawBody,
                Instant.now().getEpochSecond(),
                PaymosCatalog.DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
                DEFAULT_MAX_PAYLOAD_BYTES);
    }

    /** Verifies a webhook using primary + optional rotated previous secret with zero secret-presence or timing oracle. */
    public static VerificationResult verify(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds,
            int maxBodyBytes
    ) {
        List<String> secrets;
        if (primarySecret == null) {
            secrets = List.of();
        } else if (previousSecret == null) {
            secrets = List.of(primarySecret);
        } else {
            secrets = Arrays.asList(primarySecret, previousSecret);
        }
        return verify(secrets, signatureHeader, rawBody, nowSeconds, toleranceSeconds, maxBodyBytes);
    }

    /** Verifies a webhook from a UTF-8 string body, checking size and lone surrogates before byte allocation. */
    public static VerificationResult verifyString(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            String rawBody,
            long nowSeconds,
            long toleranceSeconds,
            int maxBodyBytes
    ) {
        if (maxBodyBytes < 1 || maxBodyBytes > MAX_PAYLOAD_BYTES_UPPER_CAP) {
            return VerificationResult.fail(
                    FailureReason.INVALID_PAYLOAD,
                    "maxBodyBytes must be between 1 and " + MAX_PAYLOAD_BYTES_UPPER_CAP + ".");
        }
        if (rawBody == null) {
            return VerificationResult.fail(FailureReason.INVALID_PAYLOAD, "Webhook raw payload must not be null.");
        }
        if (rawBody.length() > maxBodyBytes) {
            return VerificationResult.fail(
                    FailureReason.PAYLOAD_TOO_LARGE,
                    "Webhook payload exceeds maximum allowed size (" + maxBodyBytes + " bytes).");
        }
        if (PaymosRedactor.containsUnpairedSurrogate(rawBody)) {
            return VerificationResult.fail(
                    FailureReason.INVALID_PAYLOAD,
                    "Webhook raw payload must not contain unpaired UTF-16 surrogates.");
        }
        return verify(
                primarySecret,
                previousSecret,
                signatureHeader,
                rawBody.getBytes(StandardCharsets.UTF_8),
                nowSeconds,
                toleranceSeconds,
                maxBodyBytes);
    }

    /**
     * Verifies a webhook against candidate {@code whsec_*} secrets in constant time across ALL
     * {@code (secret, v1)} pairs with ZERO secret-presence or timing oracle.
     */
    public static VerificationResult verify(
            List<String> secrets,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds,
            int maxBodyBytes
    ) {
        return verifyWithMatchedSecret(
                secrets, signatureHeader, rawBody, nowSeconds, toleranceSeconds, maxBodyBytes).result();
    }

    /**
     * Verifies a webhook using primary + optional rotated previous secret while reporting the
     * explicit environment inferred from the matched signing secret.
     */
    public static MatchedVerificationResult verifyWithMatchedSecret(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds,
            int maxBodyBytes
    ) {
        List<String> secrets;
        if (primarySecret == null) {
            secrets = List.of();
        } else if (previousSecret == null) {
            secrets = List.of(primarySecret);
        } else {
            secrets = Arrays.asList(primarySecret, previousSecret);
        }
        return verifyWithMatchedSecret(
                secrets, signatureHeader, rawBody, nowSeconds, toleranceSeconds, maxBodyBytes);
    }

    /**
     * Verifies a webhook against candidate {@code whsec_*} secrets in constant time across ALL
     * {@code (secret, v1)} pairs while reporting the explicit environment inferred from the exact
     * matched secret (handling secret-list deduplication cleanly without exposing raw secrets).
     */
    public static MatchedVerificationResult verifyWithMatchedSecret(
            List<String> secrets,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds,
            int maxBodyBytes
    ) {
        // Step 1: Validate body ceiling BEFORE secret check (zero 413-vs-401 oracle).
        if (maxBodyBytes < 1 || maxBodyBytes > MAX_PAYLOAD_BYTES_UPPER_CAP) {
            return MatchedVerificationResult.failed(VerificationResult.fail(
                    FailureReason.INVALID_PAYLOAD,
                    "maxBodyBytes must be between 1 and " + MAX_PAYLOAD_BYTES_UPPER_CAP + "."));
        }
        if (rawBody == null) {
            return MatchedVerificationResult.failed(VerificationResult.fail(
                    FailureReason.INVALID_PAYLOAD, "Webhook raw payload bytes must not be null."));
        }
        if (rawBody.length > maxBodyBytes) {
            return MatchedVerificationResult.failed(VerificationResult.fail(
                    FailureReason.PAYLOAD_TOO_LARGE,
                    "Webhook payload exceeds maximum allowed size (" + maxBodyBytes + " bytes)."));
        }

        // Step 2: Validate replay tolerance (0..86400s allowing 0) and clock BEFORE secret check.
        if (toleranceSeconds < PaymosCatalog.MIN_WEBHOOK_TOLERANCE_SECONDS
                || toleranceSeconds > PaymosCatalog.MAX_WEBHOOK_TOLERANCE_SECONDS) {
            return MatchedVerificationResult.failed(VerificationResult.fail(
                    FailureReason.INVALID_TOLERANCE,
                    "Webhook tolerance must be between "
                            + PaymosCatalog.MIN_WEBHOOK_TOLERANCE_SECONDS + " and "
                            + PaymosCatalog.MAX_WEBHOOK_TOLERANCE_SECONDS + " seconds."));
        }
        if (nowSeconds <= 0L || nowSeconds > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
            return MatchedVerificationResult.failed(VerificationResult.fail(
                    FailureReason.INVALID_CLOCK,
                    "Reference Unix timestamp must be a positive 1..12-digit integer."));
        }

        // Step 3: Validate X-Webhook-Signature presence & syntax BEFORE secret check.
        if (signatureHeader == null || signatureHeader.isEmpty()) {
            return MatchedVerificationResult.failed(VerificationResult.fail(
                    FailureReason.MISSING_SIGNATURE,
                    "Missing " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " header."));
        }
        Optional<ParsedHeader> parsedOpt = parseHeader(signatureHeader);
        if (parsedOpt.isEmpty()) {
            return MatchedVerificationResult.failed(VerificationResult.fail(
                    FailureReason.MALFORMED_HEADER,
                    "Malformed " + PaymosCatalog.WEBHOOK_SIGNATURE_HEADER + " header."));
        }
        ParsedHeader parsed = parsedOpt.get();

        // Step 4: Validate replay skew BEFORE secret check (overflow-safe BigInteger arithmetic).
        BigInteger skewBig = BigInteger.valueOf(nowSeconds)
                .subtract(BigInteger.valueOf(parsed.timestamp()))
                .abs();
        long skewLong = skewBig.compareTo(BigInteger.valueOf(Long.MAX_VALUE)) <= 0
                ? skewBig.longValue()
                : Long.MAX_VALUE;
        if (skewBig.compareTo(BigInteger.valueOf(toleranceSeconds)) > 0) {
            return MatchedVerificationResult.failed(VerificationResult.fail(
                    FailureReason.TIMESTAMP_SKEW,
                    "Webhook timestamp is outside the allowed replay tolerance window.",
                    parsed.timestamp(),
                    parsed.digests().size(),
                    skewLong));
        }

        // Step 5: Normalize secrets AFTER body/header/skew validation; run constant-work dummy HMAC if missing/invalid.
        List<NormalizedSecret> secretEntries = normalizeSecrets(secrets);
        if (secretEntries.isEmpty()) {
            byte[] dummyDigest = computeHmac(DUMMY_TIMING_KEY_BYTES, parsed.timestampStr(), rawBody);
            for (byte[] candidateDigest : parsed.digests()) {
                MessageDigest.isEqual(candidateDigest, dummyDigest);
            }
            return MatchedVerificationResult.failed(VerificationResult.fail(
                    FailureReason.INVALID_SECRET,
                    "Webhook signature verification failed.",
                    parsed.timestamp(),
                    parsed.digests().size(),
                    skewLong));
        }

        // Step 6: Evaluate EVERY (secret, v1) pair with constant-time MessageDigest.isEqual (ZERO short-circuiting).
        boolean anyMatched = false;
        int matchedSecretIndex = -1;
        int matchedSignatureIndex = -1;
        boolean matchedLiveSecret = false;
        boolean matchedTestSecret = false;
        List<byte[]> digests = parsed.digests();
        for (int sIdx = 0; sIdx < secretEntries.size(); sIdx++) {
            NormalizedSecret entry = secretEntries.get(sIdx);
            byte[] expected = computeHmac(entry.bytes(), parsed.timestampStr(), rawBody);
            boolean isLiveEntry = Boolean.FALSE.equals(entry.isTest());
            boolean isTestEntry = Boolean.TRUE.equals(entry.isTest());
            for (int vIdx = 0; vIdx < digests.size(); vIdx++) {
                boolean equal = MessageDigest.isEqual(digests.get(vIdx), expected);
                boolean firstMatch = equal & (matchedSecretIndex < 0);
                anyMatched |= equal;
                matchedLiveSecret |= (equal & isLiveEntry);
                matchedTestSecret |= (equal & isTestEntry);
                if (firstMatch) {
                    matchedSecretIndex = sIdx;
                    matchedSignatureIndex = vIdx;
                }
            }
        }

        if (!anyMatched) {
            return MatchedVerificationResult.failed(VerificationResult.fail(
                    FailureReason.SIGNATURE_MISMATCH,
                    "Webhook signature verification failed.",
                    parsed.timestamp(),
                    digests.size(),
                    skewLong));
        }

        boolean envConflict = matchedLiveSecret & matchedTestSecret;
        Boolean matchedEnv = envConflict
                ? null
                : (matchedLiveSecret ? Boolean.FALSE : (matchedTestSecret ? Boolean.TRUE : null));

        PaymosWebhookEvent event = tryParseEnvelope(rawBody, parsed.timestamp(), false).orElse(null);
        String msg = "Signature valid (t=" + parsed.timestamp()
                + ", matched secret #" + (matchedSecretIndex + 1)
                + ", v1 #" + (matchedSignatureIndex + 1) + ").";
        VerificationResult result = new VerificationResult(
                true,
                null,
                msg,
                parsed.timestamp(),
                matchedSecretIndex,
                matchedSignatureIndex,
                digests.size(),
                skewLong,
                event);
        return new MatchedVerificationResult(result, matchedEnv, envConflict);
    }

    /** Verifies signature AND requires a valid strict UTF-8 / RFC 8259 Paymos webhook event JSON envelope. */
    public static VerificationResult verifyAndParseEnvelope(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds,
            boolean requireKnownEventType,
            int maxBodyBytes
    ) {
        VerificationResult res = verify(
                primarySecret, previousSecret, signatureHeader, rawBody, nowSeconds, toleranceSeconds, maxBodyBytes);
        if (!res.valid()) {
            return res;
        }
        PaymosWebhookEvent ev = res.event();
        if (ev == null || (requireKnownEventType && !PaymosCatalog.isWebhookEventType(ev.eventType()))) {
            return VerificationResult.fail(
                    FailureReason.INVALID_ENVELOPE,
                    "Signature matched, but payload is not a valid Paymos webhook event JSON envelope.",
                    res.timestamp(),
                    res.signatureCount(),
                    res.skewSeconds());
        }
        return res;
    }

    /** Generates a canonical {@code X-Webhook-Signature} header ({@code t={ts},v1={64-lower-hex}}). */
    public static String generateHeader(String secret, byte[] rawBody, long timestampSeconds) {
        PaymosRedactor.validateWebhookSecret(secret);
        String tsStr = PaymosRequestSigner.validateTimestamp(timestampSeconds);
        if (rawBody == null) {
            throw new IllegalArgumentException("Webhook raw payload must not be null.");
        }
        if (rawBody.length > MAX_PAYLOAD_BYTES_UPPER_CAP) {
            throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size.");
        }
        byte[] digest = computeHmac(secret.getBytes(StandardCharsets.UTF_8), tsStr, rawBody);
        return "t=" + tsStr + ",v1=" + LOWER_HEX.formatHex(digest);
    }

    /** Generates a rotated dual-{@code v1} header signed with primary and previous {@code whsec_*} secrets. */
    public static String generateRotatedHeader(
            String primarySecret,
            String previousSecret,
            byte[] rawBody,
            long timestampSeconds
    ) {
        PaymosRedactor.validateWebhookSecret(primarySecret);
        PaymosRedactor.validateWebhookSecret(previousSecret);
        String tsStr = PaymosRequestSigner.validateTimestamp(timestampSeconds);
        if (rawBody == null) {
            throw new IllegalArgumentException("Webhook raw payload must not be null.");
        }
        if (rawBody.length > MAX_PAYLOAD_BYTES_UPPER_CAP) {
            throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size.");
        }
        String first = LOWER_HEX.formatHex(
                computeHmac(primarySecret.getBytes(StandardCharsets.UTF_8), tsStr, rawBody));
        String second = LOWER_HEX.formatHex(
                computeHmac(previousSecret.getBytes(StandardCharsets.UTF_8), tsStr, rawBody));
        return "t=" + tsStr + ",v1=" + first + ",v1=" + second;
    }

    /** Strictly decodes UTF-8 JSON and validates a Paymos webhook event envelope without signature checking. */
    public static Optional<PaymosWebhookEvent> tryParseEnvelope(
            byte[] rawBody,
            long signatureTimestamp,
            boolean requireKnownEventType
    ) {
        if (rawBody == null) {
            return Optional.empty();
        }
        String text;
        try {
            text = StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(rawBody))
                    .toString();
        } catch (CharacterCodingException ex) {
            return Optional.empty();
        }
        String jsonText = text.startsWith("\ufeff") ? text.substring(1) : text;
        Map<String, Object> root;
        try {
            root = PaymosJson.parseObject(jsonText, MAX_JSON_DEPTH, true);
        } catch (PaymosJson.JsonException ex) {
            return Optional.empty();
        }

        Optional<String> eventIdOpt = PaymosJson.getString(root, "event_id");
        Optional<String> eventTypeOpt = PaymosJson.getString(root, "event_type");
        Optional<Long> versionOpt = PaymosJson.getLong(root, "version");
        Optional<Long> occurredAtOpt = PaymosJson.getLong(root, "occurred_at");
        Optional<Map<String, Object>> dataOpt = PaymosJson.getObject(root, "data");

        if (eventIdOpt.isEmpty()
                || eventTypeOpt.isEmpty()
                || versionOpt.isEmpty()
                || occurredAtOpt.isEmpty()
                || dataOpt.isEmpty()) {
            return Optional.empty();
        }

        String eventId = eventIdOpt.get();
        String eventType = eventTypeOpt.get();
        long version = versionOpt.get();
        long occurredAt = occurredAtOpt.get();

        if (eventId.isEmpty() || eventId.length() > 256 || PaymosRedactor.containsWhitespaceOrControl(eventId)) {
            return Optional.empty();
        }
        String safeEventId;
        try {
            safeEventId = PaymosCheckoutUrlValidator.validateSafeIdentifier(eventId, "event_id");
        } catch (IllegalArgumentException ex) {
            return Optional.empty();
        }
        if (!safeEventId.equals(eventId)) {
            return Optional.empty();
        }
        if (eventType.trim().isEmpty() || eventType.length() > 128 || PaymosRedactor.containsControlChar(eventType)) {
            return Optional.empty();
        }
        if (requireKnownEventType && !PaymosCatalog.isWebhookEventType(eventType)) {
            return Optional.empty();
        }
        if (version < 1L || version > Integer.MAX_VALUE) {
            return Optional.empty();
        }
        if (occurredAt <= 0L || occurredAt > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
            return Optional.empty();
        }
        return Optional.of(new PaymosWebhookEvent(
                safeEventId,
                eventType,
                (int) version,
                occurredAt,
                dataOpt.get(),
                jsonText,
                signatureTimestamp,
                false));
    }

    private static List<NormalizedSecret> normalizeSecrets(List<String> secrets) {
        if (secrets == null || secrets.isEmpty() || secrets.size() > MAX_SECRETS) {
            return List.of();
        }
        List<NormalizedSecret> result = new ArrayList<>(secrets.size());
        for (String s : secrets) {
            if (!PaymosRedactor.isValidWebhookSecret(s)) {
                // Fail closed uniformly if any configured candidate secret is missing/invalid.
                return List.of();
            }
            byte[] candidate = s.getBytes(StandardCharsets.UTF_8);
            boolean duplicate = false;
            for (NormalizedSecret existing : result) {
                if (Arrays.equals(existing.bytes(), candidate)) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) {
                result.add(new NormalizedSecret(candidate, inferWebhookSecretIsTest(s)));
            }
        }
        return result;
    }

    private static byte[] computeHmac(byte[] secretBytes, String timestampStr, byte[] rawBody) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(secretBytes, HMAC_ALGORITHM));
            mac.update((timestampStr + ".").getBytes(StandardCharsets.US_ASCII));
            mac.update(rawBody);
            return mac.doFinal();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex);
        }
    }

    private static boolean isSixtyFourLowerHex(String value) {
        if (value == null || value.length() != 64) {
            return false;
        }
        for (int i = 0; i < 64; i++) {
            char c = value.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                return false;
            }
        }
        return true;
    }

    private static String trimAsciiOws(String value) {
        int start = 0;
        int end = value.length();
        while (start < end && (value.charAt(start) == ' ' || value.charAt(start) == '\t')) {
            start++;
        }
        while (end > start && (value.charAt(end - 1) == ' ' || value.charAt(end - 1) == '\t')) {
            end--;
        }
        return value.substring(start, end);
    }
}
