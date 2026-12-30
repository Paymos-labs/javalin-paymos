package io.paymos.javalin;

import io.javalin.http.Context;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Strict RFC 9457 Problem Details representation, parser, serializer, and Javalin {@link Context}
 * response writer for Paymos Merchant API errors and webhook error envelopes.
 *
 * <p>All HTTP responses written by {@link #writeTo(Context)} emit:
 * <ul>
 *   <li>{@code Content-Type: application/problem+json; charset=utf-8}</li>
 *   <li>{@code X-Content-Type-Options: nosniff}</li>
 *   <li>{@code Cache-Control: no-store}</li>
 * </ul>
 * with sanitized fields and zero secret or raw exception message leakage.
 */
public record PaymosProblemDetails(
        String typeUri,
        String title,
        int status,
        String detail,
        String code,
        String field,
        String traceId,
        List<FieldError> errors
) {

    /** Base RFC 9457 Problem Details media type without charset parameter. */
    public static final String PROBLEM_JSON_MEDIA_TYPE_BASE = "application/problem+json";

    /** Canonical RFC 9457 Problem Details media type with UTF-8 charset. */
    public static final String PROBLEM_JSON_MEDIA_TYPE = "application/problem+json; charset=utf-8";

    /** Canonical Paymos RFC 9457 error documentation base URL. */
    public static final String ERROR_CODES_DOCS_URL = PaymosCatalog.ERROR_CODES_DOCS_URL;

    /** Maximum number of field errors accepted from an RFC 9457 {@code errors} array. */
    public static final int MAX_FIELD_ERRORS = 50;

    /** Maximum length of sanitized problem text fields. */
    public static final int MAX_TEXT_LENGTH = 512;

    /** Maximum raw JSON payload size accepted by strict and fallback parsers (1 MiB). */
    public static final int MAX_BODY_BYTES = PaymosCatalog.MAX_PROBLEM_BODY_BYTES;

    private static final Pattern VALID_CODE_PATTERN = Pattern.compile("\\A[a-z0-9_.-]{1,64}\\z");
    private static final Pattern SAFE_FRAGMENT_PATTERN = Pattern.compile("\\A[A-Za-z0-9_.-]{1,128}\\z");

    private static final Set<String> FORBIDDEN_EXTRA_HEADER_NAMES = Set.of(
            "content-type",
            "content-length",
            "transfer-encoding",
            "x-content-type-options",
            "cache-control",
            "authorization",
            "set-cookie",
            "cookie"
    );

    /** Individual field validation failure item inside an RFC 9457 {@code errors} array. */
    public record FieldError(String code, String field, String message) {
        public FieldError {
            if (!isSafeCode(code, List.of())) {
                throw new IllegalArgumentException(
                        "FieldError code must match ^[a-z0-9_.-]{1,64}$ and must not contain Paymos credential prefixes.");
            }
            if (message == null || message.isEmpty()) {
                throw new IllegalArgumentException("FieldError message is required.");
            }
        }
    }

    public PaymosProblemDetails {
        if (status < 400 || status > 599) {
            throw new IllegalArgumentException("RFC 9457 ProblemDetails status must be between 400 and 599.");
        }
        if (title == null || title.isEmpty()) {
            throw new IllegalArgumentException("ProblemDetails title is required.");
        }
        if (detail == null || detail.isEmpty()) {
            throw new IllegalArgumentException("ProblemDetails detail is required.");
        }
        if (!isValidTypeUri(typeUri, List.of())) {
            throw new IllegalArgumentException(
                    "RFC 9457 ProblemDetails type must be 'about:blank' or a safe https://paymos.io/... URI.");
        }
        if (code != null && !isSafeCode(code, List.of())) {
            throw new IllegalArgumentException(
                    "Problem code must match ^[a-z0-9_.-]{1,64}$ and must not contain Paymos credential prefixes.");
        }
        errors = errors == null ? List.of() : List.copyOf(errors);
        if (errors.size() > MAX_FIELD_ERRORS) {
            throw new IllegalArgumentException(
                    "ProblemDetails errors cannot exceed " + MAX_FIELD_ERRORS + " entries.");
        }
    }

    /** Converts this Problem Details envelope into an ordered map matching RFC 9457 wire format. */
    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("type", typeUri);
        map.put("title", title);
        map.put("status", status);
        map.put("detail", detail);
        if (code != null && !code.isEmpty()) {
            map.put("code", code);
        }
        if (field != null && !field.isEmpty()) {
            map.put("field", field);
        }
        if (traceId != null && !traceId.isEmpty()) {
            map.put("trace_id", traceId);
        }
        if (!errors.isEmpty()) {
            List<Map<String, Object>> errItems = new ArrayList<>(errors.size());
            for (FieldError item : errors) {
                Map<String, Object> eb = new LinkedHashMap<>();
                eb.put("code", item.code());
                if (item.field() != null && !item.field().isEmpty()) {
                    eb.put("field", item.field());
                }
                eb.put("message", item.message());
                errItems.add(eb);
            }
            map.put("errors", errItems);
        }
        return map;
    }

    /** Serializes this RFC 9457 envelope to compact UTF-8 JSON. */
    public String toJson() {
        return PaymosJson.stringify(toMap());
    }

    /**
     * Writes this RFC 9457 envelope to a Javalin {@link Context} with
     * {@code Content-Type: application/problem+json; charset=utf-8},
     * {@code X-Content-Type-Options: nosniff}, and {@code Cache-Control: no-store}.
     */
    public void writeTo(Context ctx) {
        writeTo(ctx, Map.of());
    }

    /** Writes this RFC 9457 envelope to a Javalin {@link Context} along with sanitized extra headers. */
    public void writeTo(Context ctx, Map<String, String> extraHeaders) {
        Objects.requireNonNull(ctx, "ctx");
        ctx.status(status);
        ctx.contentType(PROBLEM_JSON_MEDIA_TYPE);
        ctx.header("X-Content-Type-Options", "nosniff");
        ctx.header("Cache-Control", "no-store");
        if (extraHeaders != null && !extraHeaders.isEmpty()) {
            for (Map.Entry<String, String> entry : extraHeaders.entrySet()) {
                String k = entry.getKey();
                String v = entry.getValue();
                if (k != null && v != null
                        && PaymosWebhookVerifier.isValidRfc9110HeaderName(k)
                        && !PaymosRedactor.containsControlChar(v)
                        && !PaymosRedactor.containsUnpairedSurrogate(v)
                        && !FORBIDDEN_EXTRA_HEADER_NAMES.contains(k.toLowerCase(Locale.ROOT))) {
                    ctx.header(k, v);
                }
            }
        }
        ctx.result(toJson());
    }

    /** Returns a compact, redacted single-line summary safe for structured logs. */
    public String toSafeSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP ").append(status).append(' ');
        if (code != null && !code.isBlank()) {
            sb.append('[').append(code).append("] ");
        }
        if (!detail.isBlank()) {
            sb.append(detail);
        } else if (!title.isBlank()) {
            sb.append(title);
        } else {
            sb.append("Request failed.");
        }
        if (field != null && !field.isBlank()) {
            sb.append(" (field: ").append(field).append(')');
        } else if (!errors.isEmpty()) {
            FieldError first = errors.get(0);
            sb.append(" (");
            if (first.field() != null && !first.field().isBlank()) {
                sb.append(first.field()).append(": ");
            }
            sb.append(first.message()).append(')');
        }
        return sb.toString();
    }

    public static boolean isValidCode(String code) {
        return code != null && VALID_CODE_PATTERN.matcher(code).matches();
    }

    public static boolean isSafeCode(String code, Collection<String> activeSecrets) {
        return isValidCode(code)
                && !PaymosCheckoutUrlValidator.containsDisallowedCredentialPrefix(code)
                && PaymosRedactor.sanitizeForDisplay(code, activeSecrets).equals(code);
    }

    /**
     * Returns {@code true} iff {@code uri} is strictly {@code "about:blank"} or a safe printable-ASCII
     * {@code https://paymos.io/...} URI without credentials, ports, query strings, traversal, or secrets.
     */
    public static boolean isValidTypeUri(String uri, Collection<String> activeSecrets) {
        if (uri == null || uri.isEmpty() || uri.length() > MAX_TEXT_LENGTH) {
            return false;
        }
        if ("about:blank".equals(uri)) {
            return true;
        }
        if (!PaymosCheckoutUrlValidator.isPrintableAsciiOnly(uri)
                || PaymosCheckoutUrlValidator.containsDisallowedUriDelimiter(uri)) {
            return false;
        }
        for (int i = 0; i < uri.length(); i++) {
            char c = uri.charAt(i);
            if (c == '\\' || c == '@' || c == '?' || c == ';') {
                return false;
            }
        }
        if (!uri.startsWith("https://paymos.io")) {
            return false;
        }
        String rest = uri.substring("https://paymos.io".length());
        String pathPart;
        String fragmentPart;
        if (rest.isEmpty()) {
            pathPart = "/";
            fragmentPart = null;
        } else if (rest.charAt(0) == '/') {
            int hashIdx = rest.indexOf('#');
            if (hashIdx >= 0) {
                pathPart = rest.substring(0, hashIdx);
                fragmentPart = rest.substring(hashIdx + 1);
            } else {
                pathPart = rest;
                fragmentPart = null;
            }
        } else if (rest.charAt(0) == '#') {
            pathPart = "/";
            fragmentPart = rest.substring(1);
        } else {
            return false;
        }

        URI parsedUri;
        try {
            parsedUri = URI.create(uri);
        } catch (IllegalArgumentException ex) {
            return false;
        }
        if (!"https".equals(parsedUri.getScheme())
                || !"paymos.io".equals(parsedUri.getHost())
                || parsedUri.getPort() != -1
                || parsedUri.getRawUserInfo() != null
                || parsedUri.getRawQuery() != null) {
            return false;
        }
        try {
            PaymosCheckoutUrlValidator.validateApiPath(pathPart);
        } catch (IllegalArgumentException ex) {
            return false;
        }
        if (fragmentPart != null && !SAFE_FRAGMENT_PATTERN.matcher(fragmentPart).matches()) {
            return false;
        }

        PaymosCheckoutUrlValidator.MultiPassResult pathPasses =
                PaymosCheckoutUrlValidator.inspectMultiPassBestEffort(pathPart);
        PaymosCheckoutUrlValidator.MultiPassResult uriPasses =
                PaymosCheckoutUrlValidator.inspectMultiPassBestEffort(uri);
        if (pathPasses.exceededMaxPasses() || uriPasses.exceededMaxPasses()) {
            return false;
        }
        for (String p : pathPasses.passes()) {
            if (!isSafeDecodedTypePass(p, activeSecrets)) {
                return false;
            }
        }
        for (String p : uriPasses.passes()) {
            if (!isSafeDecodedTypePass(p, activeSecrets)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isSafeDecodedTypePass(String pass, Collection<String> activeSecrets) {
        return !PaymosRedactor.containsControlChar(pass)
                && !PaymosCheckoutUrlValidator.containsDisallowedUriDelimiter(pass)
                && !PaymosCheckoutUrlValidator.containsDisallowedCredentialPrefix(pass)
                && PaymosRedactor.redact(pass, activeSecrets).equals(pass);
    }

    public static String typeUriForCode(String code) {
        return isSafeCode(code, List.of()) ? ERROR_CODES_DOCS_URL + "#" + code : ERROR_CODES_DOCS_URL;
    }

    public static String defaultCodeForStatus(int httpStatus) {
        return PaymosCatalog.httpErrorCategory(httpStatus).orElseGet(() -> switch (httpStatus) {
            case 405 -> "method_not_allowed";
            case 413 -> "payload_too_large";
            case 415 -> "unsupported_media_type";
            case 502 -> "bad_gateway";
            case 504 -> "request_timeout";
            default -> "api_error";
        });
    }

    public static String defaultTitleForStatus(int httpStatus) {
        return switch (httpStatus) {
            case 400 -> "Bad Request";
            case 401 -> "Unauthorized";
            case 403 -> "Forbidden";
            case 404 -> "Not Found";
            case 405 -> "Method Not Allowed";
            case 409 -> "Conflict";
            case 410 -> "Gone";
            case 413 -> "Payload Too Large";
            case 415 -> "Unsupported Media Type";
            case 429 -> "Too Many Requests";
            case 500 -> "Internal Server Error";
            case 502 -> "Bad Gateway";
            case 503 -> "Service Unavailable";
            case 504 -> "Gateway Timeout";
            default -> "Paymos API Error";
        };
    }

    /**
     * Constructs a canonical HTTP {@code 403 Forbidden} RFC 9457 Problem Details envelope for
     * webhook environment mismatches ({@code code = "environment_mismatch"}).
     */
    public static PaymosProblemDetails environmentMismatch() {
        return environmentMismatch("Webhook event environment does not match configured signing secret.");
    }

    /**
     * Constructs a sanitized HTTP {@code 403 Forbidden} RFC 9457 Problem Details envelope for
     * webhook environment mismatches ({@code code = "environment_mismatch"}) with a custom detail.
     */
    public static PaymosProblemDetails environmentMismatch(String detail) {
        return localError(403, "environment_mismatch", "Forbidden", detail);
    }

    /** Constructs a sanitized, redacted local RFC 9457 Problem Details envelope. */
    public static PaymosProblemDetails localError(int status, String code, String title, String detail) {
        return localError(status, code, title, detail, null, List.of(), List.of());
    }

    /** Constructs a sanitized, redacted local RFC 9457 Problem Details envelope with optional field errors and secrets. */
    public static PaymosProblemDetails localError(
            int status,
            String code,
            String title,
            String detail,
            String field,
            List<FieldError> errors,
            Collection<String> activeSecrets
    ) {
        if (status < 400 || status > 599) {
            throw new IllegalArgumentException("RFC 9457 ProblemDetails status must be between 400 and 599.");
        }
        Collection<String> secrets = activeSecrets == null ? List.of() : activeSecrets;
        String safeCode = isSafeCode(code, secrets) ? code : defaultCodeForStatus(status);
        String cleanedTitle = cleanText(title, 160, secrets);
        String cleanedDetail = cleanText(detail, MAX_TEXT_LENGTH, secrets);
        String safeTitle = !cleanedTitle.isEmpty() ? cleanedTitle : defaultTitleForStatus(status);
        String safeDetail = !cleanedDetail.isEmpty() ? cleanedDetail : safeTitle;
        String cleanedField = field == null ? "" : cleanText(field, 128, secrets);
        String safeField = cleanedField.isEmpty() ? null : cleanedField;

        List<FieldError> safeErrors = new ArrayList<>();
        if (errors != null) {
            int limit = Math.min(errors.size(), MAX_FIELD_ERRORS);
            for (int i = 0; i < limit; i++) {
                FieldError fe = errors.get(i);
                if (fe == null) {
                    continue;
                }
                String cleanMsg = cleanText(fe.message(), 240, secrets);
                if (cleanMsg.isEmpty()) {
                    continue;
                }
                String feCode = isSafeCode(fe.code(), secrets) ? fe.code() : defaultCodeForStatus(status);
                String feFieldClean = fe.field() == null ? "" : cleanText(fe.field(), 128, secrets);
                safeErrors.add(new FieldError(feCode, feFieldClean.isEmpty() ? null : feFieldClean, cleanMsg));
            }
        }
        return new PaymosProblemDetails(
                typeUriForCode(safeCode),
                safeTitle,
                status,
                safeDetail,
                safeCode,
                safeField,
                null,
                safeErrors
        );
    }

    /** Strictly parses an RFC 9457 Problem Details JSON response body, returning empty if malformed or untrusted. */
    public static Optional<PaymosProblemDetails> parseStrict(
            String rawBody,
            Integer expectedHttpStatus,
            Collection<String> activeSecrets
    ) {
        if (rawBody == null || rawBody.trim().isEmpty()) {
            return Optional.empty();
        }
        if (rawBody.length() > MAX_BODY_BYTES || rawBody.getBytes(StandardCharsets.UTF_8).length > MAX_BODY_BYTES) {
            return Optional.empty();
        }
        if (expectedHttpStatus != null && (expectedHttpStatus < 400 || expectedHttpStatus > 599)) {
            return Optional.empty();
        }
        Map<String, Object> map;
        try {
            map = PaymosJson.parseObject(rawBody, PaymosJson.DEFAULT_MAX_DEPTH, false);
        } catch (PaymosJson.JsonException ex) {
            return Optional.empty();
        }
        return parseStrictMap(map, expectedHttpStatus, activeSecrets);
    }

    /** Strictly parses a pre-decoded JSON object map as an RFC 9457 Problem Details envelope. */
    @SuppressWarnings("unchecked")
    public static Optional<PaymosProblemDetails> parseStrictMap(
            Map<String, Object> map,
            Integer expectedHttpStatus,
            Collection<String> activeSecrets
    ) {
        if (map == null) {
            return Optional.empty();
        }
        if (expectedHttpStatus != null && (expectedHttpStatus < 400 || expectedHttpStatus > 599)) {
            return Optional.empty();
        }
        Collection<String> secrets = activeSecrets == null ? List.of() : activeSecrets;

        Integer bodyStatus = null;
        Object rawStatusObj = map.get("status");
        if (rawStatusObj != null) {
            Optional<Long> parsedStatus = PaymosJson.getLong(map, "status");
            if (parsedStatus.isEmpty() || parsedStatus.get() < 400L || parsedStatus.get() > 599L) {
                return Optional.empty();
            }
            int intStatus = parsedStatus.get().intValue();
            if (expectedHttpStatus != null && expectedHttpStatus != intStatus) {
                return Optional.empty();
            }
            bodyStatus = intStatus;
        }
        int resolvedStatus;
        if (bodyStatus != null) {
            resolvedStatus = bodyStatus;
        } else if (expectedHttpStatus != null) {
            resolvedStatus = expectedHttpStatus;
        } else {
            return Optional.empty();
        }

        String resolvedType;
        Object rawTypeObj = map.get("type");
        if (rawTypeObj == null) {
            resolvedType = "about:blank";
        } else if (rawTypeObj instanceof String s && isValidTypeUri(s, secrets)) {
            resolvedType = s;
        } else {
            return Optional.empty();
        }

        String resolvedCode = null;
        Object rawCodeObj = map.get("code");
        if (rawCodeObj != null) {
            if (rawCodeObj instanceof String s && isSafeCode(s, secrets)) {
                resolvedCode = s;
            } else {
                return Optional.empty();
            }
        }

        String rawTitle = expectOptionalString(map, "title");
        if (rawTitle == INVALID_STRING_SENTINEL) {
            return Optional.empty();
        }
        String rawDetail = expectOptionalString(map, "detail");
        if (rawDetail == INVALID_STRING_SENTINEL) {
            return Optional.empty();
        }
        String rawField = expectOptionalString(map, "field");
        if (rawField == INVALID_STRING_SENTINEL) {
            return Optional.empty();
        }
        String rawTraceId = expectOptionalString(map, "trace_id");
        if (rawTraceId == INVALID_STRING_SENTINEL) {
            return Optional.empty();
        }

        String cleanedTitle = rawTitle == null ? "" : cleanText(rawTitle, 160, secrets);
        String cleanedDetail = rawDetail == null ? "" : cleanText(rawDetail, MAX_TEXT_LENGTH, secrets);
        String cleanedField = rawField == null ? "" : cleanText(rawField, 128, secrets);
        String cleanedTraceId = rawTraceId == null ? "" : cleanText(rawTraceId, 128, secrets);

        List<FieldError> fieldErrors = new ArrayList<>();
        Object rawErrorsObj = map.get("errors");
        if (rawErrorsObj != null) {
            if (!(rawErrorsObj instanceof List<?> list)) {
                return Optional.empty();
            }
            for (Object item : list) {
                if (fieldErrors.size() >= MAX_FIELD_ERRORS) {
                    break;
                }
                if (!(item instanceof Map<?, ?> rawErrMap)) {
                    return Optional.empty();
                }
                Map<String, Object> m = (Map<String, Object>) rawErrMap;
                Optional<String> errCodeOpt = PaymosJson.getString(m, "code");
                if (errCodeOpt.isEmpty() || !isSafeCode(errCodeOpt.get(), secrets)) {
                    return Optional.empty();
                }
                Optional<String> errMsgOpt = PaymosJson.getString(m, "message");
                if (errMsgOpt.isEmpty()) {
                    return Optional.empty();
                }
                String errFieldRaw = expectOptionalString(m, "field");
                if (errFieldRaw == INVALID_STRING_SENTINEL) {
                    return Optional.empty();
                }
                String cleanedMsg = cleanText(errMsgOpt.get(), 240, secrets);
                if (cleanedMsg.isEmpty()) {
                    return Optional.empty();
                }
                String cleanedErrField = errFieldRaw == null ? "" : cleanText(errFieldRaw, 128, secrets);
                fieldErrors.add(new FieldError(
                        errCodeOpt.get(),
                        cleanedErrField.isEmpty() ? null : cleanedErrField,
                        cleanedMsg));
            }
        }

        boolean hasMarker = !cleanedTitle.isEmpty()
                || !cleanedDetail.isEmpty()
                || resolvedCode != null
                || !fieldErrors.isEmpty();
        if (!hasMarker) {
            return Optional.empty();
        }

        String safeTitle = !cleanedTitle.isEmpty() ? cleanedTitle : defaultTitleForStatus(resolvedStatus);
        String safeDetail = !cleanedDetail.isEmpty() ? cleanedDetail : safeTitle;
        return Optional.of(new PaymosProblemDetails(
                resolvedType,
                safeTitle,
                resolvedStatus,
                safeDetail,
                resolvedCode,
                cleanedField.isEmpty() ? null : cleanedField,
                cleanedTraceId.isEmpty() ? null : cleanedTraceId,
                fieldErrors));
    }

    /** Parses an RFC 9457 body or falls back to a safe fixed status summary (never echoing raw HTML/text). */
    @SuppressWarnings("unchecked")
    public static PaymosProblemDetails parseOrFallback(
            int httpStatus,
            String rawBody,
            Collection<String> activeSecrets
    ) {
        int baseStatus = (httpStatus >= 400 && httpStatus <= 599) ? httpStatus : 502;
        Collection<String> secrets = activeSecrets == null ? List.of() : activeSecrets;
        if (rawBody != null
                && rawBody.length() <= MAX_BODY_BYTES
                && !rawBody.trim().isEmpty()
                && rawBody.getBytes(StandardCharsets.UTF_8).length <= MAX_BODY_BYTES) {
            try {
                Map<String, Object> map = PaymosJson.parseObject(rawBody, PaymosJson.DEFAULT_MAX_DEPTH, false);
                Optional<PaymosProblemDetails> strict = parseStrictMap(map, baseStatus, secrets);
                if (strict.isPresent()) {
                    return strict.get();
                }
                String cleanedTitle = PaymosJson.getString(map, "title")
                        .map(t -> cleanText(t, 160, secrets)).orElse("");
                String cleanedDetail = PaymosJson.getString(map, "detail")
                        .map(d -> cleanText(d, MAX_TEXT_LENGTH, secrets)).orElse("");
                String cleanedField = PaymosJson.getString(map, "field")
                        .map(f -> cleanText(f, 128, secrets)).orElse("");
                String cleanedTraceId = PaymosJson.getString(map, "trace_id")
                        .map(t -> cleanText(t, 128, secrets)).orElse("");
                String rawCode = PaymosJson.getString(map, "code").orElse(null);
                String rawType = PaymosJson.getString(map, "type").orElse(null);

                List<FieldError> fieldErrors = new ArrayList<>();
                PaymosJson.getArray(map, "errors").ifPresent(arr -> {
                    for (Object item : arr) {
                        if (fieldErrors.size() >= MAX_FIELD_ERRORS) {
                            break;
                        }
                        if (item instanceof Map<?, ?> rawErrMap) {
                            Map<String, Object> errObj = (Map<String, Object>) rawErrMap;
                            Optional<String> rc = PaymosJson.getString(errObj, "code");
                            Optional<String> rm = PaymosJson.getString(errObj, "message");
                            if (rc.isPresent() && rm.isPresent()) {
                                String cleanMsg = cleanText(rm.get(), 240, secrets);
                                if (!cleanMsg.isEmpty()) {
                                    String safeCode = isSafeCode(rc.get(), secrets)
                                            ? rc.get()
                                            : defaultCodeForStatus(baseStatus);
                                    String cleanF = PaymosJson.getString(errObj, "field")
                                            .map(f -> cleanText(f, 128, secrets)).orElse("");
                                    fieldErrors.add(new FieldError(safeCode, cleanF.isEmpty() ? null : cleanF, cleanMsg));
                                }
                            }
                        }
                    }
                });

                boolean hasUsable = !cleanedTitle.isEmpty()
                        || !cleanedDetail.isEmpty()
                        || isSafeCode(rawCode, secrets)
                        || !fieldErrors.isEmpty();
                if (hasUsable) {
                    String safeCode = isSafeCode(rawCode, secrets) ? rawCode : defaultCodeForStatus(baseStatus);
                    String safeType = isValidTypeUri(rawType, secrets) ? rawType : typeUriForCode(safeCode);
                    String safeTitle = !cleanedTitle.isEmpty() ? cleanedTitle : defaultTitleForStatus(baseStatus);
                    String safeDetail = !cleanedDetail.isEmpty() ? cleanedDetail : safeTitle;
                    return new PaymosProblemDetails(
                            safeType,
                            safeTitle,
                            baseStatus,
                            safeDetail,
                            safeCode,
                            cleanedField.isEmpty() ? null : cleanedField,
                            cleanedTraceId.isEmpty() ? null : cleanedTraceId,
                            fieldErrors);
                }
            } catch (PaymosJson.JsonException ignored) {
                // Fall back to safe fixed status summary below.
            }
        }
        String fallbackCode = defaultCodeForStatus(baseStatus);
        String fallbackTitle = defaultTitleForStatus(baseStatus);
        return new PaymosProblemDetails(
                typeUriForCode(fallbackCode),
                fallbackTitle,
                baseStatus,
                "Paymos API returned HTTP " + baseStatus + " (" + fallbackTitle + ").",
                fallbackCode,
                null,
                null,
                List.of());
    }

    private static final String INVALID_STRING_SENTINEL = new String(new char[0]);

    private static String expectOptionalString(Map<String, Object> map, String key) {
        Object v = map.get(key);
        if (v == null) {
            return null;
        }
        if (v instanceof String s) {
            return s;
        }
        return INVALID_STRING_SENTINEL;
    }

    private static String cleanText(String value, int maxLen, Collection<String> activeSecrets) {
        if (value == null) {
            return "";
        }
        return PaymosRedactor.redactAndTruncate(value, maxLen, activeSecrets, "...");
    }
}
