package io.paymos.javalin;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Strict Paymos Hosted Checkout URL allowlist validator, single API origin lock
 * ({@code https://api.paymos.io} with explicit boolean loopback opt-in only), 6-pass API path
 * validator, identifier validator, and RFC 3986 percent-encoding engine.
 *
 * <p>Hosted Checkout URLs are strictly allowlisted to:
 * <ul>
 *   <li>{@code https://checkout.paymos.io/invoice/{id}}</li>
 *   <li>{@code https://pay.paymos.io/i/{id}}</li>
 * </ul>
 * where {@code {id}} is {@code 1..128} ASCII {@code [A-Za-z0-9_-]} rejecting separator-anchored
 * Paymos credential prefixes ({@code pk_}, {@code rk_}, {@code sk_}, {@code rs_}, {@code whsec_},
 * {@code wgt_}) while allowing valid English IDs such as {@code inv_orders_live_1},
 * {@code orders_live_1}, and {@code task_live_1}.
 */
public final class PaymosCheckoutUrlValidator {

    /** Maximum permitted URL or request path length in characters. */
    public static final int MAX_URL_LENGTH = 2048;

    /** Maximum percent-decoding passes allowed before failing closed on deeply nested encoding. */
    public static final int MAX_DECODE_PASSES = 6;

    private static final Pattern SAFE_CHECKOUT_ID_PATTERN = Pattern.compile("\\A[A-Za-z0-9_-]{1,128}\\z");
    private static final Pattern SAFE_IDENTIFIER_PATTERN = Pattern.compile("\\A[A-Za-z0-9_\\-.:]{1,128}\\z");
    private static final Pattern LOOPBACK_ORIGIN_PATTERN =
            Pattern.compile("\\Ahttp://(127\\.0\\.0\\.1|localhost|\\[::1]):([1-9][0-9]{0,4})/?\\z");
    private static final Pattern FORBIDDEN_PATH_PERCENT_PATTERN =
            Pattern.compile("(?i)%(?:2e|2f|3b|5c|3f|23|0[0-9a-f]|1[0-9a-f]|7f)");

    private PaymosCheckoutUrlValidator() {
    }

    /** Result of bounded multi-pass percent-decoding (raw pass 0 through pass 6). */
    public record MultiPassResult(List<String> passes, boolean exceededMaxPasses) {
    }

    /** Strictly locks the Paymos Merchant API origin to {@code https://api.paymos.io}. */
    public static String validateApiOrigin(String baseUrl) {
        return validateApiBaseUrl(baseUrl, false);
    }

    /**
     * Validates and normalizes the Paymos Merchant API base URL.
     *
     * <p>Production and Sandbox share the single canonical host {@code https://api.paymos.io}.
     * Cleartext loopback origins ({@code http://127.0.0.1:<port>}, {@code http://localhost:<port>},
     * {@code http://[::1]:<port>}) are allowed ONLY when {@code allowInsecureLoopback == true}.
     */
    public static String validateApiBaseUrl(String baseUrl, boolean allowInsecureLoopback) {
        if (baseUrl == null
                || baseUrl.isEmpty()
                || baseUrl.length() > MAX_URL_LENGTH
                || !isPrintableAsciiOnly(baseUrl)
                || containsBaseUrlForbiddenChars(baseUrl)) {
            throw new IllegalArgumentException(
                    "API origin is strictly locked to " + PaymosCatalog.API_BASE_URL + ".");
        }
        if (PaymosCatalog.API_BASE_URL.equals(baseUrl)
                || (PaymosCatalog.API_BASE_URL + "/").equals(baseUrl)) {
            return PaymosCatalog.API_BASE_URL;
        }
        if (allowInsecureLoopback) {
            Matcher matcher = LOOPBACK_ORIGIN_PATTERN.matcher(baseUrl);
            if (matcher.matches()) {
                String host = matcher.group(1);
                int port = Integer.parseInt(matcher.group(2));
                if (port < 1 || port > 65535) {
                    throw new IllegalArgumentException("Loopback API port is out of range (1..65535).");
                }
                URI uri;
                try {
                    uri = URI.create(baseUrl);
                } catch (IllegalArgumentException ex) {
                    throw new IllegalArgumentException("API base URL is not a valid URI.");
                }
                String rawPath = uri.getRawPath();
                if ("http".equals(uri.getScheme())
                        && uri.getRawUserInfo() == null
                        && uri.getRawQuery() == null
                        && uri.getRawFragment() == null
                        && (rawPath == null || rawPath.isEmpty() || "/".equals(rawPath))) {
                    return "http://" + host + ":" + port;
                }
            }
        }
        throw new IllegalArgumentException(
                "API origin is strictly locked to " + PaymosCatalog.API_BASE_URL
                        + " (loopback HTTP requires explicit allowInsecureLoopback = true).");
    }

    /** Returns {@code true} iff {@code baseUrl} is strictly {@code https://api.paymos.io}. */
    public static boolean isPaymosApiOrigin(String baseUrl) {
        try {
            return PaymosCatalog.API_BASE_URL.equals(validateApiOrigin(baseUrl));
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    /**
     * Strictly validates an API request path against traversal, matrix params ({@code ;}),
     * smuggling, disallowed URI delimiters, multi-pass percent-encoding ({@code > 6} passes), and
     * anchored Paymos credential prefixes.
     */
    public static String validateApiPath(String path) {
        if (path == null
                || path.isEmpty()
                || path.length() > MAX_URL_LENGTH
                || path.charAt(0) != '/'
                || !isPrintableAsciiOnly(path)
                || containsDisallowedUriDelimiter(path)
                || path.contains("//")
                || path.indexOf('\\') >= 0
                || path.indexOf('?') >= 0
                || path.indexOf('#') >= 0
                || path.indexOf(';') >= 0
                || hasMalformedPercentEscape(path)
                || FORBIDDEN_PATH_PERCENT_PATTERN.matcher(path).find()) {
            throw new IllegalArgumentException(
                    "API request path must start with '/' and contain only safe printable ASCII segments without ';', '?', '#', '\\', or encoded controls.");
        }
        if (hasDotSegment(path)) {
            throw new IllegalArgumentException("API request path must not contain '.' or '..' segments.");
        }
        if (containsDisallowedCredentialPrefix(path)) {
            throw new IllegalArgumentException("API request path must not contain embedded Paymos credential prefixes.");
        }

        URI parsedUri;
        try {
            parsedUri = URI.create(PaymosCatalog.API_BASE_URL + path);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("API request path is not a valid RFC 3986 URI path.");
        }
        if (!path.equals(parsedUri.getRawPath())
                || parsedUri.getRawQuery() != null
                || parsedUri.getRawFragment() != null) {
            throw new IllegalArgumentException("API request path failed canonical URI verification.");
        }

        for (String segment : path.split("/", -1)) {
            if (".".equals(segment) || "..".equals(segment)) {
                throw new IllegalArgumentException("API request path must not contain '.' or '..' segments.");
            }
            MultiPassResult segPasses = inspectMultiPassPercentStrict(segment);
            if (segPasses.exceededMaxPasses()) {
                throw new IllegalArgumentException("API request path contains deeply nested percent-encoding.");
            }
            for (String decoded : segPasses.passes()) {
                if (".".equals(decoded)
                        || "..".equals(decoded)
                        || decoded.indexOf('/') >= 0
                        || decoded.indexOf('\\') >= 0
                        || decoded.indexOf('?') >= 0
                        || decoded.indexOf('#') >= 0
                        || decoded.indexOf(';') >= 0
                        || PaymosRedactor.containsControlChar(decoded)
                        || containsDisallowedUriDelimiter(decoded)) {
                    throw new IllegalArgumentException("API request path contains disallowed percent-encoded characters.");
                }
                if (containsDisallowedCredentialPrefix(decoded)) {
                    throw new IllegalArgumentException("API request path must not contain embedded Paymos credential prefixes.");
                }
            }
        }

        MultiPassResult fullPasses = inspectMultiPassPercentStrict(path);
        if (fullPasses.exceededMaxPasses()) {
            throw new IllegalArgumentException("API request path contains deeply nested percent-encoding.");
        }
        for (String decodedPath : fullPasses.passes()) {
            if (!isPrintableAsciiOnly(decodedPath)
                    || containsDisallowedUriDelimiter(decodedPath)
                    || decodedPath.contains("//")
                    || decodedPath.indexOf('\\') >= 0
                    || decodedPath.indexOf('?') >= 0
                    || decodedPath.indexOf('#') >= 0
                    || decodedPath.indexOf(';') >= 0
                    || hasDotSegment(decodedPath)
                    || containsDisallowedCredentialPrefix(decodedPath)
                    || FORBIDDEN_PATH_PERCENT_PATTERN.matcher(decodedPath).find()) {
                throw new IllegalArgumentException(
                        "API request path failed multi-pass traversal, matrix-param, or credential validation.");
            }
        }
        return path;
    }

    /** Validates a Paymos invoice identifier ({@code 1..128} ASCII {@code [A-Za-z0-9_-]}). */
    public static String validateInvoiceId(String invoiceId) {
        if (invoiceId == null || !SAFE_CHECKOUT_ID_PATTERN.matcher(invoiceId).matches()) {
            throw new IllegalArgumentException(
                    "invoiceId must be 1..128 ASCII letters, digits, underscores, or hyphens.");
        }
        if (containsDisallowedCredentialPrefix(invoiceId) || !PaymosRedactor.redact(invoiceId).equals(invoiceId)) {
            throw new IllegalArgumentException(
                    "invoiceId must not contain embedded Paymos credential prefixes.");
        }
        return invoiceId;
    }

    /** Validates a safe Paymos event or external identifier ({@code 1..128} ASCII {@code [A-Za-z0-9_.:-]}). */
    public static String validateSafeIdentifier(String value, String label) {
        if (value == null) {
            throw new IllegalArgumentException(label + " is required.");
        }
        if (PaymosRedactor.containsControlChar(value) || PaymosRedactor.containsUnpairedSurrogate(value)) {
            throw new IllegalArgumentException(
                    label + " must not contain control characters or unpaired surrogates.");
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(label + " is required.");
        }
        if (".".equals(trimmed) || "..".equals(trimmed) || trimmed.contains("..")) {
            throw new IllegalArgumentException(label + " must not contain dot path segments.");
        }
        if (!SAFE_IDENTIFIER_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException(
                    label + " must be 1..128 characters using letters, digits, '-', '_', '.', or ':'.");
        }
        if (containsDisallowedCredentialPrefix(trimmed)) {
            throw new IllegalArgumentException(
                    label + " must not contain embedded Paymos credential prefixes.");
        }
        return trimmed;
    }

    /** Returns {@code true} iff {@code url} strictly matches {@code https://checkout.paymos.io/invoice/{id}} or {@code https://pay.paymos.io/i/{id}}. */
    public static boolean isValidCheckoutUrl(String url) {
        return diagnoseCheckoutUrl(url).isEmpty();
    }

    /** Diagnoses why a candidate Hosted Checkout URL fails strict allowlist validation, or empty if valid. */
    public static Optional<String> diagnoseCheckoutUrl(String url) {
        try {
            validateCheckoutUrl(url);
            return Optional.empty();
        } catch (IllegalArgumentException ex) {
            return Optional.ofNullable(ex.getMessage());
        }
    }

    /** Strictly validates and parses a canonical Paymos Hosted Checkout URL. */
    public static URI validateCheckoutUrl(String url) {
        if (url == null || url.isEmpty() || url.length() > MAX_URL_LENGTH) {
            throw new IllegalArgumentException(
                    "Checkout URL must be a non-empty canonical URL within " + MAX_URL_LENGTH + " characters.");
        }
        if (!isPrintableAsciiOnly(url)) {
            throw new IllegalArgumentException(
                    "Checkout URL must contain only printable ASCII characters without whitespace or controls.");
        }
        if (url.indexOf('?') >= 0) {
            throw new IllegalArgumentException("Checkout URL must not contain a query string ('?').");
        }
        if (url.indexOf('#') >= 0) {
            throw new IllegalArgumentException("Checkout URL must not contain a fragment ('#').");
        }
        if (url.indexOf('%') >= 0) {
            throw new IllegalArgumentException("Checkout URL must not contain percent-encoding ('%').");
        }
        if (url.indexOf('@') >= 0) {
            throw new IllegalArgumentException("Checkout URL must not contain userinfo ('@').");
        }
        if (url.indexOf(';') >= 0 || url.indexOf('\\') >= 0 || containsDisallowedUriDelimiter(url)) {
            throw new IllegalArgumentException("Checkout URL contains disallowed URI delimiter characters.");
        }
        if (!url.startsWith("https://")) {
            throw new IllegalArgumentException("Checkout URL must use https://.");
        }

        String afterScheme = url.substring("https://".length());
        int slashIdx = afterScheme.indexOf('/');
        if (slashIdx <= 0) {
            throw new IllegalArgumentException("Checkout URL must include a canonical checkout path.");
        }

        String rawAuthority = afterScheme.substring(0, slashIdx);
        if (rawAuthority.indexOf(':') >= 0) {
            throw new IllegalArgumentException("Checkout URL must not specify an explicit port.");
        }
        if (rawAuthority.endsWith(".")) {
            throw new IllegalArgumentException("Checkout URL host must not have a trailing dot.");
        }

        String expectedHost;
        String expectedPrefix;
        if (PaymosCatalog.CHECKOUT_HOST.equals(rawAuthority)) {
            expectedHost = PaymosCatalog.CHECKOUT_HOST;
            expectedPrefix = "/invoice/";
        } else if (PaymosCatalog.SHORT_CHECKOUT_HOST.equals(rawAuthority)) {
            expectedHost = PaymosCatalog.SHORT_CHECKOUT_HOST;
            expectedPrefix = "/i/";
        } else {
            throw new IllegalArgumentException("Checkout URL host must be checkout.paymos.io or pay.paymos.io.");
        }

        String rawPath = afterScheme.substring(slashIdx);
        if (rawPath.contains("..") || rawPath.contains("//")) {
            throw new IllegalArgumentException("Checkout URL path must not contain traversal or empty segments.");
        }
        if (!rawPath.startsWith(expectedPrefix)) {
            throw new IllegalArgumentException("Checkout URL path must start with " + expectedPrefix + ".");
        }

        String safeId = rawPath.substring(expectedPrefix.length());
        validateInvoiceId(safeId);
        if (containsDisallowedCredentialPrefix(url)) {
            throw new IllegalArgumentException("Checkout URL must not contain embedded Paymos credential prefixes.");
        }

        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Checkout URL is not a valid URI.");
        }

        if (!"https".equals(uri.getScheme())
                || !expectedHost.equals(uri.getHost())
                || uri.getPort() != -1
                || uri.getRawUserInfo() != null
                || uri.getRawQuery() != null
                || uri.getRawFragment() != null
                || !rawPath.equals(uri.getRawPath())) {
            throw new IllegalArgumentException("Checkout URL failed canonical URI verification.");
        }
        return uri;
    }

    /** Builds a validated canonical Paymos Hosted Checkout URL. */
    public static String buildCheckoutUrl(String invoiceId, boolean shortUrl) {
        String cleanId = validateInvoiceId(invoiceId);
        String prefix = shortUrl ? PaymosCatalog.SHORT_CHECKOUT_BASE_URL : PaymosCatalog.CHECKOUT_BASE_URL;
        return validateCheckoutUrl(prefix + cleanId).toString();
    }

    /** RFC 3986 percent-encodes a UTF-8 string keeping only unreserved chars ({@code A-Z a-z 0-9 - . _ ~}). */
    public static String rfc3986Encode(String value) {
        if (value == null) {
            throw new IllegalArgumentException("Value to RFC 3986 encode must not be null.");
        }
        if (PaymosRedactor.containsUnpairedSurrogate(value)) {
            throw new IllegalArgumentException(
                    "Value to RFC 3986 encode must not contain unpaired UTF-16 surrogates.");
        }
        return PaymosRedactor.rfc3986EncodeBytes(value.getBytes(StandardCharsets.UTF_8), true);
    }

    /** Returns {@code true} iff every character is printable non-space ASCII ({@code 0x21..0x7E}). */
    public static boolean isPrintableAsciiOnly(String value) {
        return value != null && PaymosRedactor.isPrintableAsciiOnly(value);
    }

    /** Strict multi-pass percent-decoding (up to 6 passes), failing on malformed escapes or invalid UTF-8. */
    public static MultiPassResult inspectMultiPassPercentStrict(String value) {
        if (value == null) {
            throw new IllegalArgumentException("Value must not be null.");
        }
        if (PaymosRedactor.containsUnpairedSurrogate(value)) {
            throw new IllegalArgumentException("Value must not contain unpaired UTF-16 surrogates.");
        }
        List<String> passes = new ArrayList<>(MAX_DECODE_PASSES + 1);
        passes.add(value);
        if (value.indexOf('%') < 0) {
            return new MultiPassResult(List.copyOf(passes), false);
        }
        String current = value;
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            if (hasMalformedPercentEscape(current)) {
                throw new IllegalArgumentException("Malformed percent-encoding sequence.");
            }
            String decoded = decodePercentStrictUtf8(current);
            if (decoded.equals(current)) {
                return new MultiPassResult(List.copyOf(passes), false);
            }
            passes.add(decoded);
            current = decoded;
        }
        if (current.indexOf('%') >= 0) {
            if (hasMalformedPercentEscape(current)) {
                throw new IllegalArgumentException("Malformed percent-encoding sequence.");
            }
            String probe = decodePercentStrictUtf8(current);
            if (!probe.equals(current)) {
                return new MultiPassResult(List.copyOf(passes), true);
            }
        }
        return new MultiPassResult(List.copyOf(passes), false);
    }

    static MultiPassResult inspectMultiPassBestEffort(String value) {
        if (value == null) {
            return new MultiPassResult(List.of(), false);
        }
        List<String> passes = new ArrayList<>(MAX_DECODE_PASSES + 1);
        passes.add(value);
        String current = value;
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            if (!hasValidPercentEscape(current)) {
                return new MultiPassResult(List.copyOf(passes), false);
            }
            String next = decodeValidPercentRunsOnce(current);
            if (next.equals(current)) {
                return new MultiPassResult(List.copyOf(passes), false);
            }
            passes.add(next);
            current = next;
        }
        boolean stillDecodes = hasValidPercentEscape(current) && !decodeValidPercentRunsOnce(current).equals(current);
        return new MultiPassResult(List.copyOf(passes), stillDecodes);
    }

    static boolean containsDisallowedCredentialPrefix(String value) {
        return PaymosRedactor.containsAnchoredSecretPrefix(value)
                || PaymosRedactor.containsAnchoredShortKeyPrefix(value);
    }

    static boolean containsDisallowedUriDelimiter(String value) {
        for (int i = 0; i < value.length(); i++) {
            switch (value.charAt(i)) {
                case '{', '}', '[', ']', '|', '^', '<', '>', '"', '`', '\'' -> {
                    return true;
                }
                default -> {
                }
            }
        }
        return false;
    }

    static boolean hasMalformedPercentEscape(String value) {
        int len = value.length();
        for (int i = 0; i < len; i++) {
            if (value.charAt(i) == '%') {
                if (i + 2 >= len || hexDigit(value.charAt(i + 1)) < 0 || hexDigit(value.charAt(i + 2)) < 0) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasValidPercentEscape(String value) {
        if (value == null) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i + 2 < len; i++) {
            if (value.charAt(i) == '%' && hexDigit(value.charAt(i + 1)) >= 0 && hexDigit(value.charAt(i + 2)) >= 0) {
                return true;
            }
        }
        return false;
    }

    static String decodePercentStrictUtf8(String value) {
        int len = value.length();
        ByteArrayOutputStream out = new ByteArrayOutputStream(len);
        int i = 0;
        while (i < len) {
            char c = value.charAt(i);
            if (c == '%') {
                if (i + 2 >= len) {
                    throw new IllegalArgumentException("Malformed percent-escape sequence.");
                }
                int hi = hexDigit(value.charAt(i + 1));
                int lo = hexDigit(value.charAt(i + 2));
                if (hi < 0 || lo < 0) {
                    throw new IllegalArgumentException("Malformed percent-escape sequence.");
                }
                out.write((hi << 4) | lo);
                i += 3;
            } else if (c < 0x80) {
                out.write(c);
                i++;
            } else if (Character.isHighSurrogate(c)) {
                if (i + 1 >= len || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    throw new IllegalArgumentException("Unpaired UTF-16 surrogate in percent-encoded string.");
                }
                out.writeBytes(value.substring(i, i + 2).getBytes(StandardCharsets.UTF_8));
                i += 2;
            } else if (Character.isLowSurrogate(c)) {
                throw new IllegalArgumentException("Unpaired UTF-16 surrogate in percent-encoded string.");
            } else {
                out.writeBytes(String.valueOf(c).getBytes(StandardCharsets.UTF_8));
                i++;
            }
        }
        try {
            return StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(out.toByteArray()))
                    .toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("Invalid UTF-8 percent-encoded sequence.");
        }
    }

    private static String decodeValidPercentRunsOnce(String value) {
        int len = value.length();
        StringBuilder out = new StringBuilder(len);
        int i = 0;
        while (i < len) {
            if (i + 2 < len && value.charAt(i) == '%'
                    && hexDigit(value.charAt(i + 1)) >= 0
                    && hexDigit(value.charAt(i + 2)) >= 0) {
                ByteArrayOutputStream run = new ByteArrayOutputStream();
                while (i + 2 < len && value.charAt(i) == '%'
                        && hexDigit(value.charAt(i + 1)) >= 0
                        && hexDigit(value.charAt(i + 2)) >= 0) {
                    run.write((hexDigit(value.charAt(i + 1)) << 4) | hexDigit(value.charAt(i + 2)));
                    i += 3;
                }
                try {
                    out.append(StandardCharsets.UTF_8
                            .newDecoder()
                            .onMalformedInput(CodingErrorAction.REPLACE)
                            .onUnmappableCharacter(CodingErrorAction.REPLACE)
                            .decode(ByteBuffer.wrap(run.toByteArray())));
                } catch (CharacterCodingException ex) {
                    out.append('\ufffd');
                }
            } else {
                out.append(value.charAt(i));
                i++;
            }
        }
        return out.toString();
    }

    private static boolean hasDotSegment(String path) {
        for (String seg : path.split("/", -1)) {
            if (".".equals(seg) || "..".equals(seg)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsBaseUrlForbiddenChars(String value) {
        for (int i = 0; i < value.length(); i++) {
            switch (value.charAt(i)) {
                case '{', '}', '|', '^', '<', '>', '"', '`', '\'', '\\', '?', '#', '@', '%', ';' -> {
                    return true;
                }
                default -> {
                }
            }
        }
        return false;
    }

    static int hexDigit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }
}
