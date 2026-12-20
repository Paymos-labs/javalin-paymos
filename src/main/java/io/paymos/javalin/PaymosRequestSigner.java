package io.paymos.javalin;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Canonical Paymos Merchant API v1 HMAC-SHA256 request signer, RFC 3986 encode-before-sort query
 * canonicalizer, and 6-pass percent-decoded route/role/environment policy validator.
 *
 * <p>Exact wire contract (single shared host {@code https://api.paymos.io} for both Production
 * and Sandbox; explicit boolean {@code allowInsecureLoopback = true} opt-in for local test servers
 * only):
 * <ul>
 *   <li>{@code Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}}</li>
 *   <li>{@code X-Request-Timestamp: {unix_seconds}}</li>
 *   <li>Canonical 5-line string: {@code {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}}</li>
 *   <li>{@code body_hash}: lowercase hex SHA-256 of exact UTF-8 body bytes, or {@code ""} when empty
 *       (never {@code sha256("")}).</li>
 *   <li>Refuses unsigned {@code /v1/time*}, {@code ;} matrix params, {@code wgt_*} widget keys,
 *       live/test credential mismatches, live credentials on {@code /v1/sandbox/*}, and role
 *       mismatches (e.g. {@code /v1/sandbox/balances} requires {@code rk_test_*}).</li>
 * </ul>
 */
public final class PaymosRequestSigner {

    /** Maximum accepted HTTP method token length. */
    public static final int MAX_HTTP_METHOD_LENGTH = 32;

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWER_HEX = HexFormat.of();
    private static final Pattern ASCII_METHOD_PATTERN = Pattern.compile("\\A[A-Za-z]+\\z");
    private static final Pattern ENCODED_CONTROL_PATTERN =
            Pattern.compile("(?i)%(?:0[0-9a-f]|1[0-9a-f]|7f)");

    private PaymosRequestSigner() {
    }

    /** Immutable signed request bundle with a secret-redacted {@link #toString()}. */
    public record SignedRequest(
            String baseUrl,
            String path,
            String query,
            String timestamp,
            String bodyHash,
            String stringToSign,
            String signature,
            String authorization,
            Map<String, String> headers
    ) {
        public SignedRequest {
            Objects.requireNonNull(baseUrl, "baseUrl");
            Objects.requireNonNull(path, "path");
            Objects.requireNonNull(query, "query");
            Objects.requireNonNull(timestamp, "timestamp");
            Objects.requireNonNull(bodyHash, "bodyHash");
            Objects.requireNonNull(stringToSign, "stringToSign");
            Objects.requireNonNull(signature, "signature");
            Objects.requireNonNull(authorization, "authorization");
            headers = Map.copyOf(Objects.requireNonNull(headers, "headers"));
        }

        /** Returns the complete canonical request URL ({@code baseUrl + path + query}). */
        public String requestUrl() {
            return baseUrl + path + query;
        }

        @Override
        public String toString() {
            return "SignedRequest[baseUrl=" + baseUrl
                    + ", path=" + path
                    + ", timestamp=" + timestamp
                    + ", bodyHash=" + bodyHash
                    + ", signature=" + PaymosRedactor.REDACTED
                    + ", authorization=" + PaymosCatalog.AUTHORIZATION_SCHEME_PREFIX + PaymosRedactor.REDACTED + "]";
        }
    }

    private record EncodedPair(String key, String value) implements Comparable<EncodedPair> {
        @Override
        public int compareTo(EncodedPair other) {
            int cmp = this.key.compareTo(other.key);
            return cmp != 0 ? cmp : this.value.compareTo(other.value);
        }
    }

    /** Validates the Merchant API base URL (locked to {@code https://api.paymos.io} unless loopback opt-in is true). */
    public static String validateBaseUrl(String baseUrl, boolean allowInsecureLoopback) {
        return PaymosCheckoutUrlValidator.validateApiBaseUrl(baseUrl, allowInsecureLoopback);
    }

    /** Validates a strict positive {@code 1..12}-digit canonical Unix timestamp string. */
    public static String validateTimestamp(String timestamp) {
        if (!isCanonicalPositiveTimestamp(timestamp)) {
            throw new IllegalArgumentException(
                    "Request timestamp must be a positive 1..12-digit Unix timestamp without leading zeros.");
        }
        return timestamp;
    }

    /** Validates a strict positive {@code 1..12}-digit Unix timestamp integer. */
    public static String validateTimestamp(long timestampSeconds) {
        if (timestampSeconds <= 0L || timestampSeconds > PaymosCatalog.MAX_UNIX_TIMESTAMP) {
            throw new IllegalArgumentException(
                    "Request timestamp must be between 1 and " + PaymosCatalog.MAX_UNIX_TIMESTAMP + ".");
        }
        return Long.toString(timestampSeconds);
    }

    /** Returns {@code true} iff {@code value} is a canonical positive {@code 1..12}-digit Unix timestamp string. */
    public static boolean isCanonicalPositiveTimestamp(String value) {
        if (value == null || value.isEmpty() || value.length() > 12 || value.charAt(0) == '0') {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        try {
            long parsed = Long.parseLong(value);
            return parsed > 0L && parsed <= PaymosCatalog.MAX_UNIX_TIMESTAMP;
        } catch (NumberFormatException ex) {
            return false;
        }
    }

    /**
     * Computes the canonical Paymos body hash: lowercase hex SHA-256 of exact bytes, or {@code ""}
     * when there is no body (never {@code sha256("")}).
     */
    public static String bodyHash(byte[] body) {
        if (body == null || body.length == 0) {
            return "";
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(body);
            return LOWER_HEX.formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable in the JRE.", ex);
        }
    }

    /** Computes the canonical Paymos body hash from a UTF-8 string (empty string yields {@code ""}). */
    public static String bodyHash(String body) {
        if (body == null || body.isEmpty()) {
            return "";
        }
        if (PaymosRedactor.containsUnpairedSurrogate(body)) {
            throw new IllegalArgumentException("Request body must not contain unpaired UTF-16 surrogates.");
        }
        return bodyHash(body.getBytes(StandardCharsets.UTF_8));
    }

    /** Builds a deterministic RFC 3986 query string using strict encode-before-sort ordering. */
    public static String buildQuery(Map<String, ?> params) {
        if (params == null || params.isEmpty()) {
            return "";
        }
        List<EncodedPair> pairs = new ArrayList<>();
        for (Map.Entry<String, ?> entry : params.entrySet()) {
            String key = entry.getKey();
            validateQueryKey(key);
            Object raw = entry.getValue();
            if (raw == null) {
                continue;
            }
            String encKey = PaymosCheckoutUrlValidator.rfc3986Encode(key);
            if (raw instanceof Collection<?> col) {
                for (Object item : col) {
                    if (item != null) {
                        addEncodedQueryValue(pairs, encKey, String.valueOf(item));
                    }
                }
            } else {
                addEncodedQueryValue(pairs, encKey, String.valueOf(raw));
            }
        }
        return formatEncodedPairs(pairs);
    }

    /** Builds a deterministic RFC 3986 query string from ordered key-value entries (supporting repeated keys). */
    public static String buildQuery(List<Map.Entry<String, String>> params) {
        if (params == null || params.isEmpty()) {
            return "";
        }
        List<EncodedPair> pairs = new ArrayList<>(params.size());
        for (Map.Entry<String, String> entry : params) {
            if (entry == null) {
                continue;
            }
            String key = entry.getKey();
            validateQueryKey(key);
            String val = entry.getValue();
            if (val != null) {
                addEncodedQueryValue(pairs, PaymosCheckoutUrlValidator.rfc3986Encode(key), val);
            }
        }
        return formatEncodedPairs(pairs);
    }

    /** Validates and canonicalizes a raw query string using RFC 3986 encode-before-sort ordering. */
    public static String canonicalizeQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return "";
        }
        if ("?".equals(rawQuery)) {
            throw new IllegalArgumentException("Query string must not be a bare '?'.");
        }
        if (!PaymosCheckoutUrlValidator.isPrintableAsciiOnly(rawQuery)
                || PaymosCheckoutUrlValidator.containsDisallowedUriDelimiter(rawQuery)
                || rawQuery.indexOf('\\') >= 0
                || rawQuery.indexOf('#') >= 0) {
            throw new IllegalArgumentException(
                    "Query string must contain printable ASCII without whitespace, controls, '\\', disallowed delimiters, or '#'.");
        }
        String trimmed = rawQuery.startsWith("?") ? rawQuery.substring(1) : rawQuery;
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Query string must not be a bare '?'.");
        }
        if (trimmed.indexOf('?') >= 0) {
            throw new IllegalArgumentException("Query string must not contain multiple '?' characters.");
        }
        List<EncodedPair> pairs = parseAndValidateQueryPairs(trimmed);
        return formatEncodedPairs(pairs);
    }

    /** Returns {@code true} iff {@code path} (raw or up to 6-pass percent-decoded) targets unsigned {@code /v1/time*}. */
    public static boolean isUnsignedRoute(String path) {
        String cleanPath = PaymosCheckoutUrlValidator.validateApiPath(path);
        PaymosCheckoutUrlValidator.MultiPassResult mp = PaymosCheckoutUrlValidator.inspectMultiPassPercentStrict(cleanPath);
        if (mp.exceededMaxPasses()) {
            throw new IllegalArgumentException("API request path contains deeply nested percent-encoding.");
        }
        for (String candidate : mp.passes()) {
            if (candidate.indexOf(';') >= 0) {
                throw new IllegalArgumentException("API request path must not contain matrix parameters (';').");
            }
            if (matchesRoutePrefix(normalizeRouteCandidate(candidate), "/v1/time")) {
                return true;
            }
        }
        return false;
    }

    /** Enforces Paymos route-vs-role and environment policy across raw and up to 6-pass percent-decoded lowercase paths. */
    public static void validateKeyForRoute(PaymosRedactor.KeyMetadata keyMeta, String path) {
        Objects.requireNonNull(keyMeta, "keyMeta");
        String cleanPath = PaymosCheckoutUrlValidator.validateApiPath(path);
        PaymosCheckoutUrlValidator.MultiPassResult mp = PaymosCheckoutUrlValidator.inspectMultiPassPercentStrict(cleanPath);
        if (mp.exceededMaxPasses()) {
            throw new IllegalArgumentException("API request path contains deeply nested percent-encoding.");
        }
        for (String candidate : mp.passes()) {
            validateSingleRoutePass(keyMeta, candidate);
        }
    }

    /** Builds the exact canonical 5-line string signed by Paymos Merchant API requests. */
    public static String stringToSign(String timestamp, String method, String path, String query, byte[] body) {
        String validTs = validateTimestamp(timestamp);
        if (method == null || method.length() > MAX_HTTP_METHOD_LENGTH || !ASCII_METHOD_PATTERN.matcher(method).matches()) {
            throw new IllegalArgumentException(
                    "HTTP method must be a non-empty ASCII alphabetic token (at most " + MAX_HTTP_METHOD_LENGTH + " characters).");
        }
        String validPath = PaymosCheckoutUrlValidator.validateApiPath(path);
        String safeQuery = query == null ? "" : query;
        if (!safeQuery.isEmpty()) {
            validateFormattedQuery(safeQuery);
        }
        return validTs + "\n" + method.toUpperCase(Locale.ROOT) + "\n" + validPath + "\n" + safeQuery + "\n" + bodyHash(body);
    }

    /** Builds the exact canonical 5-line string from a UTF-8 body string. */
    public static String stringToSign(String timestamp, String method, String path, String query, String body) {
        if (body != null && PaymosRedactor.containsUnpairedSurrogate(body)) {
            throw new IllegalArgumentException("Request body must not contain unpaired UTF-16 surrogates.");
        }
        byte[] bytes = (body == null || body.isEmpty()) ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        return stringToSign(timestamp, method, path, query, bytes);
    }

    /** Computes a Base64-encoded HMAC-SHA256 signature over the canonical string. */
    public static String sign(String apiSecret, String canonicalString) {
        PaymosRedactor.validateApiSecret(apiSecret);
        if (canonicalString == null) {
            throw new IllegalArgumentException("Canonical string is required.");
        }
        if (PaymosRedactor.containsUnpairedSurrogate(canonicalString)) {
            throw new IllegalArgumentException("Canonical string must not contain unpaired UTF-16 surrogates.");
        }
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(apiSecret.getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM));
            byte[] sig = mac.doFinal(canonicalString.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(sig);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex);
        }
    }

    /** Signs a Paymos Merchant API v1 request against {@code https://api.paymos.io}. */
    public static SignedRequest signRequest(
            String apiKey,
            String apiSecret,
            String method,
            String path,
            Map<String, ?> queryParams,
            byte[] body,
            long timestampSeconds
    ) {
        return signRequest(
                PaymosCatalog.API_BASE_URL,
                false,
                apiKey,
                apiSecret,
                method,
                path,
                queryParams,
                body,
                timestampSeconds);
    }

    /** Signs a Paymos Merchant API v1 request with a UTF-8 body string against {@code https://api.paymos.io}. */
    public static SignedRequest signRequest(
            String apiKey,
            String apiSecret,
            String method,
            String path,
            Map<String, ?> queryParams,
            String body,
            long timestampSeconds
    ) {
        if (body != null && PaymosRedactor.containsUnpairedSurrogate(body)) {
            throw new IllegalArgumentException("Request body must not contain unpaired UTF-16 surrogates.");
        }
        byte[] bytes = (body == null || body.isEmpty()) ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        return signRequest(apiKey, apiSecret, method, path, queryParams, bytes, timestampSeconds);
    }

    /** Signs a Paymos Merchant API v1 request with explicit base URL and loopback opt-in flag. */
    public static SignedRequest signRequest(
            String baseUrl,
            boolean allowInsecureLoopback,
            String apiKey,
            String apiSecret,
            String method,
            String path,
            Map<String, ?> queryParams,
            byte[] body,
            long timestampSeconds
    ) {
        String normalizedBaseUrl = validateBaseUrl(baseUrl, allowInsecureLoopback);
        PaymosRedactor.KeyMetadata keyMeta = PaymosRedactor.validateCredentialPair(apiKey, apiSecret);
        String ts = validateTimestamp(timestampSeconds);
        String cleanPath = PaymosCheckoutUrlValidator.validateApiPath(path);
        validateKeyForRoute(keyMeta, cleanPath);
        rejectActiveSecretInParams(queryParams, apiSecret);
        String query = buildQuery(queryParams);
        rejectActiveSecretInComponent(cleanPath, apiSecret, "Request path");
        rejectActiveSecretInComponent(query, apiSecret, "Query string");
        return buildSignedRequest(normalizedBaseUrl, apiKey, apiSecret, ts, method, cleanPath, query, body);
    }

    /** Signs a Paymos Merchant API v1 request using a raw or pre-formatted query string and UTF-8 body. */
    public static SignedRequest signRequestRawQuery(
            String apiKey,
            String apiSecret,
            String method,
            String path,
            String rawQuery,
            String body,
            long timestampSeconds
    ) {
        return signRequestRawQuery(
                PaymosCatalog.API_BASE_URL,
                false,
                apiKey,
                apiSecret,
                method,
                path,
                rawQuery,
                body,
                timestampSeconds);
    }

    /** Signs a Paymos Merchant API v1 request using raw query, UTF-8 body, and explicit base URL / loopback opt-in. */
    public static SignedRequest signRequestRawQuery(
            String baseUrl,
            boolean allowInsecureLoopback,
            String apiKey,
            String apiSecret,
            String method,
            String path,
            String rawQuery,
            String body,
            long timestampSeconds
    ) {
        if (body != null && PaymosRedactor.containsUnpairedSurrogate(body)) {
            throw new IllegalArgumentException("Request body must not contain unpaired UTF-16 surrogates.");
        }
        String normalizedBaseUrl = validateBaseUrl(baseUrl, allowInsecureLoopback);
        PaymosRedactor.KeyMetadata keyMeta = PaymosRedactor.validateCredentialPair(apiKey, apiSecret);
        String ts = validateTimestamp(timestampSeconds);
        String cleanPath = PaymosCheckoutUrlValidator.validateApiPath(path);
        validateKeyForRoute(keyMeta, cleanPath);
        String query = canonicalizeQuery(rawQuery);
        rejectActiveSecretInComponent(cleanPath, apiSecret, "Request path");
        rejectActiveSecretInComponent(query, apiSecret, "Query string");
        byte[] bodyBytes = (body == null || body.isEmpty()) ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        return buildSignedRequest(normalizedBaseUrl, apiKey, apiSecret, ts, method, cleanPath, query, bodyBytes);
    }

    private static SignedRequest buildSignedRequest(
            String baseUrl,
            String apiKey,
            String apiSecret,
            String ts,
            String method,
            String cleanPath,
            String query,
            byte[] body
    ) {
        String hash = bodyHash(body);
        String canonical = stringToSign(ts, method, cleanPath, query, body);
        String sig = sign(apiSecret, canonical);
        String auth = PaymosCatalog.AUTHORIZATION_SCHEME_PREFIX + apiKey + ":" + sig;
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put(PaymosCatalog.AUTHORIZATION_HEADER, auth);
        headers.put(PaymosCatalog.REQUEST_TIMESTAMP_HEADER, ts);
        return new SignedRequest(baseUrl, cleanPath, query, ts, hash, canonical, sig, auth, headers);
    }

    private static void validateQueryKey(String key) {
        if (key == null
                || key.trim().isEmpty()
                || PaymosRedactor.containsControlChar(key)
                || PaymosRedactor.containsUnpairedSurrogate(key)) {
            throw new IllegalArgumentException(
                    "Query parameter keys must be non-blank without control characters or unpaired surrogates.");
        }
        rejectEmbeddedCredentialPrefix(key, "Query parameter key");
    }

    private static void addEncodedQueryValue(List<EncodedPair> pairs, String encKey, String value) {
        if (PaymosRedactor.containsControlChar(value) || PaymosRedactor.containsUnpairedSurrogate(value)) {
            throw new IllegalArgumentException(
                    "Query parameter values must not contain control characters or unpaired surrogates.");
        }
        if (!value.isEmpty()) {
            rejectEmbeddedCredentialPrefix(value, "Query parameter value");
            pairs.add(new EncodedPair(encKey, PaymosCheckoutUrlValidator.rfc3986Encode(value)));
        }
    }

    private static String formatEncodedPairs(List<EncodedPair> pairs) {
        if (pairs.isEmpty()) {
            return "";
        }
        Collections.sort(pairs);
        StringBuilder sb = new StringBuilder("?");
        for (int i = 0; i < pairs.size(); i++) {
            if (i > 0) {
                sb.append('&');
            }
            EncodedPair pair = pairs.get(i);
            sb.append(pair.key()).append('=').append(pair.value());
        }
        return sb.toString();
    }

    private static String normalizeRouteCandidate(String path) {
        String lowered = path.toLowerCase(Locale.ROOT);
        while (lowered.length() > 1 && lowered.endsWith("/")) {
            lowered = lowered.substring(0, lowered.length() - 1);
        }
        return lowered;
    }

    private static boolean matchesRoutePrefix(String normalizedLowerPath, String prefix) {
        return normalizedLowerPath.equals(prefix) || normalizedLowerPath.startsWith(prefix + "/");
    }

    private static void validateSingleRoutePass(PaymosRedactor.KeyMetadata keyMeta, String candidatePath) {
        if (candidatePath.indexOf(';') >= 0) {
            throw new IllegalArgumentException("API request path must not contain matrix parameters (';').");
        }
        String normalized = normalizeRouteCandidate(candidatePath);

        if (matchesRoutePrefix(normalized, "/v1/time")) {
            throw new IllegalArgumentException(
                    "GET /v1/time is an unsigned public endpoint and must not be signed with an API key.");
        }

        if (matchesRoutePrefix(normalized, "/v1/sandbox")) {
            if (keyMeta.environment() != PaymosRedactor.KeyEnvironment.SANDBOX) {
                throw new IllegalArgumentException(
                        "Sandbox routes (/v1/sandbox/...) require a Sandbox (*_test_*) API key and secret.");
            }
            if (matchesRoutePrefix(normalized, "/v1/sandbox/withdrawals")
                    || matchesRoutePrefix(normalized, "/v1/sandbox/balances")) {
                if (keyMeta.role() != PaymosRedactor.KeyRole.PAYOUT) {
                    throw new IllegalArgumentException(
                            "Sandbox withdrawal and balance routes require a Payout key (rk_test_*).");
                }
            } else if (matchesRoutePrefix(normalized, "/v1/sandbox/invoices")
                    || matchesRoutePrefix(normalized, "/v1/sandbox/payment-channels")
                    || matchesRoutePrefix(normalized, "/v1/sandbox/payment-channel-deposits")
                    || matchesRoutePrefix(normalized, "/v1/sandbox/refunds")) {
                if (keyMeta.role() != PaymosRedactor.KeyRole.PAYMENT) {
                    throw new IllegalArgumentException(
                            "Sandbox invoice, payment channel, and refund routes require a Payment key (pk_test_*).");
                }
            } else {
                throw new IllegalArgumentException(
                        "Unrecognized /v1/sandbox/* route rejected (fail-closed policy).");
            }
            return;
        }

        if (matchesRoutePrefix(normalized, "/v1/balances")
                || matchesRoutePrefix(normalized, "/v1/withdrawals")) {
            if (keyMeta.role() != PaymosRedactor.KeyRole.PAYOUT) {
                throw new IllegalArgumentException(
                        "Balance and withdrawal routes require a Payout key (rk_live_* or rk_test_*).");
            }
            return;
        }

        if (matchesRoutePrefix(normalized, "/v1/invoices")
                || matchesRoutePrefix(normalized, "/v1/payment-channels")
                || matchesRoutePrefix(normalized, "/v1/payment-channel-deposits")
                || matchesRoutePrefix(normalized, "/v1/refunds")) {
            if (keyMeta.role() != PaymosRedactor.KeyRole.PAYMENT) {
                throw new IllegalArgumentException(
                        "Invoice, payment channel, and refund routes require a Payment key (pk_live_* or pk_test_*).");
            }
        }
    }

    private static void validateFormattedQuery(String query) {
        if (!query.startsWith("?")
                || "?".equals(query)
                || !PaymosCheckoutUrlValidator.isPrintableAsciiOnly(query)
                || PaymosCheckoutUrlValidator.containsDisallowedUriDelimiter(query)
                || query.indexOf('\\') >= 0
                || query.indexOf('#') >= 0
                || query.indexOf('?', 1) >= 0) {
            throw new IllegalArgumentException(
                    "Non-empty query string must start with '?', contain valid key=value pairs, and omit '#', '\\', disallowed delimiters, or duplicate '?'.");
        }
        parseAndValidateQueryPairs(query.substring(1));
    }

    private static List<EncodedPair> parseAndValidateQueryPairs(String rawWithoutQuestionMark) {
        List<EncodedPair> out = new ArrayList<>();
        for (String part : rawWithoutQuestionMark.split("&", -1)) {
            int eq = part.indexOf('=');
            if (eq < 1 || eq == part.length() - 1) {
                throw new IllegalArgumentException("Each query parameter must be formatted as key=value.");
            }
            String rawKey = part.substring(0, eq);
            String rawVal = part.substring(eq + 1);
            if (rawVal.indexOf('=') >= 0) {
                throw new IllegalArgumentException("Query parameter values must percent-encode '=' as '%3D'.");
            }
            if (PaymosCheckoutUrlValidator.hasMalformedPercentEscape(rawKey)
                    || PaymosCheckoutUrlValidator.hasMalformedPercentEscape(rawVal)
                    || ENCODED_CONTROL_PATTERN.matcher(rawKey).find()
                    || ENCODED_CONTROL_PATTERN.matcher(rawVal).find()) {
                throw new IllegalArgumentException(
                        "Query string contains malformed or disallowed percent-encoding.");
            }
            String decKey = PaymosCheckoutUrlValidator.decodePercentStrictUtf8(rawKey);
            String decVal = PaymosCheckoutUrlValidator.decodePercentStrictUtf8(rawVal);
            if (decKey.isEmpty() || decVal.isEmpty()
                    || PaymosRedactor.containsControlChar(decKey)
                    || PaymosRedactor.containsControlChar(decVal)) {
                throw new IllegalArgumentException("Query parameters must be non-empty without control characters.");
            }
            rejectEmbeddedCredentialPrefix(rawKey, "Query parameter key");
            rejectEmbeddedCredentialPrefix(decKey, "Query parameter key");
            rejectEmbeddedCredentialPrefix(rawVal, "Query parameter value");
            rejectEmbeddedCredentialPrefix(decVal, "Query parameter value");
            out.add(new EncodedPair(
                    PaymosCheckoutUrlValidator.rfc3986Encode(decKey),
                    PaymosCheckoutUrlValidator.rfc3986Encode(decVal)));
        }
        return out;
    }

    private static void rejectEmbeddedCredentialPrefix(String value, String label) {
        if (value == null || value.isEmpty()) {
            return;
        }
        PaymosCheckoutUrlValidator.MultiPassResult mp = PaymosCheckoutUrlValidator.inspectMultiPassBestEffort(value);
        if (mp.exceededMaxPasses()) {
            throw new IllegalArgumentException(label + " contains deeply nested percent-encoding.");
        }
        for (String pass : mp.passes()) {
            if (PaymosRedactor.containsControlChar(pass)) {
                throw new IllegalArgumentException(label + " must not contain control characters.");
            }
            if (PaymosCheckoutUrlValidator.containsDisallowedCredentialPrefix(pass)) {
                throw new IllegalArgumentException(label + " must not contain Paymos credential prefixes.");
            }
        }
    }

    private static void rejectActiveSecretInParams(Map<String, ?> params, String apiSecret) {
        if (params == null || params.isEmpty() || apiSecret == null || apiSecret.isEmpty()) {
            return;
        }
        for (Map.Entry<String, ?> entry : params.entrySet()) {
            rejectActiveSecretInComponent(entry.getKey(), apiSecret, "Query parameter key");
            Object raw = entry.getValue();
            if (raw instanceof Collection<?> col) {
                for (Object item : col) {
                    if (item != null) {
                        rejectActiveSecretInComponent(String.valueOf(item), apiSecret, "Query parameter value");
                    }
                }
            } else if (raw != null) {
                rejectActiveSecretInComponent(String.valueOf(raw), apiSecret, "Query parameter value");
            }
        }
    }

    private static void rejectActiveSecretInComponent(String component, String apiSecret, String label) {
        if (component == null || component.isEmpty() || apiSecret == null || apiSecret.isEmpty()) {
            return;
        }
        byte[] secretBytes = apiSecret.getBytes(StandardCharsets.UTF_8);
        String encodedUpper = PaymosRedactor.rfc3986EncodeBytes(secretBytes, true);
        String encodedLower = PaymosRedactor.rfc3986EncodeBytes(secretBytes, false);
        if (component.contains(apiSecret) || component.contains(encodedUpper) || component.contains(encodedLower)) {
            throw new IllegalArgumentException(label + " must not contain the API signing secret.");
        }
        for (String variant : PaymosRedactor.decodeEscapedVariants(component)) {
            if (variant.contains(apiSecret) || variant.contains(encodedUpper) || variant.contains(encodedLower)) {
                throw new IllegalArgumentException(label + " must not contain an encoded API signing secret.");
            }
        }
    }
}
