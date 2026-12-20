package io.paymos.javalin;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Strictly {@code O(N)} linear-time, fail-closed secret redactor, API credential validator,
 * key masker, safe truncation helper, and ECMA-48 ANSI/control scrubber for Paymos Javalin apps.
 *
 * <p>Hardened against:
 * <ul>
 *   <li>Multi-pass escape evasion (raw + up to 6 passes of {@code %XX}, braced
 *       {@code \u005Cu{000...HEX}}, 8-hex {@code \u005CUXXXXXXXX} before 4-hex
 *       {@code \u005CuXXXX}, surrogate pairs, {@code \u005CxXX}, {@code \/}, {@code \"},
 *       {@code \'}, control escapes, and double-escaped backslashes), failing closed to
 *       {@code [REDACTED]} above 6 passes.</li>
 *   <li>7-bit and 8-bit C1 ANSI CSI, bounded OSC/DCS/SOS/PM/APC (with strictly monotonic
 *       {@code BoundedStringTermScanner}), nF ESC, 2-byte ESC, lone UTF-16 surrogates, and C0/C1
 *       control splices — including secrets spliced inside terminated OSC/DCS/SOS/PM/APC bodies
 *       and combined prefix-gluing + mid-token splices.</li>
 *   <li>Single-{@code =} Base64 tokens inside JSON/quoted strings via {@code O(N)} line-scoped
 *       quote-parity tracking (exempting English contractions and plural possessives like
 *       {@code users'}, distinguishing odd/even backslash run depths, and resetting parity only on
 *       raw single-unit newlines) while preserving genuine RFC 9110 {@code WWW-Authenticate}
 *       challenges.</li>
 *   <li>{@code O(N)} Knuth-Morris-Pratt (KMP) explicit secret matching with {@code \r}/{@code \r\n}
 *       and control-scrubbed variants.</li>
 * </ul>
 */
public final class PaymosRedactor {

    /** Canonical redaction placeholder. */
    public static final String REDACTED = "[REDACTED]";

    /** Minimum character length required for explicit caller secrets to avoid corrupting prose. */
    public static final int MIN_EXPLICIT_SECRET_LENGTH = 6;

    /** Maximum accepted length for Paymos API keys, secrets, and webhook signing secrets. */
    public static final int MAX_CREDENTIAL_LENGTH = 256;

    /** Maximum escape-decoding passes before failing closed to {@value #REDACTED}. */
    public static final int MAX_DECODE_PASSES = 6;

    /** Maximum ANSI string payload (OSC/DCS/SOS/PM/APC) length scanned before treating introducer as lone. */
    private static final int MAX_ANSI_STRING_PAYLOAD_LEN = 4096;

    private static final int MAX_CHALLENGE_PARAM_VALUE_LEN = 256;
    private static final String REDACTED_UPPER = REDACTED.toUpperCase(Locale.ROOT);

    /** Canonical Paymos credential prefixes. */
    public static final List<String> CREDENTIAL_PREFIXES = List.of(
            "pk_live_", "pk_test_",
            "rk_live_", "rk_test_",
            "sk_live_", "sk_test_",
            "rs_live_", "rs_test_",
            "whsec_", "wgt_"
    );

    /** RFC 9110 authentication challenge parameter names preserved only when validly quoted. */
    public static final Set<String> CHALLENGE_PARAM_NAMES = Set.of(
            "realm",
            "charset",
            "error",
            "error_description",
            "error_uri",
            "scope"
    );

    private static final int MAX_CHALLENGE_PARAM_LEN = 17; // "error_description".length()

    private static final Set<String> AUTH_PROSE_STOPWORDS = Set.of(
            "authentication", "authorization", "basic", "bearer",
            "credentials", "credential", "token", "tokens",
            "header", "headers", "scheme", "signature",
            "signing", "secret", "verification", "digest",
            "validation", "setup", "mode", "access",
            "auth", "request", "payload", "mismatch",
            "missing", "invalid", "required", "failed",
            "error", "paymos", "expired", "revoked",
            "refreshed", "format", "type", "prefix",
            "length", "status"
    );

    private static final Pattern API_KEY_PATTERN =
            Pattern.compile("\\A(pk|rk)_(live|test)_([!-9;-~]+)\\z");
    private static final Pattern API_SECRET_PATTERN =
            Pattern.compile("\\Ask_(live|test)_([\\x21-\\x7e]+)\\z");
    private static final Pattern WEBHOOK_SECRET_PATTERN =
            Pattern.compile("\\Awhsec_[\\x21-\\x7e]+\\z");
    private static final Pattern ANCHORED_SECRET_PREFIX_PATTERN =
            Pattern.compile("(?i)(?:\\A|[^A-Za-z0-9])(?:(?:pk|rk|sk|rs)_(?:live|test)_|(?:whsec|wgt)_)");
    private static final Pattern ANCHORED_SHORT_KEY_PREFIX_PATTERN =
            Pattern.compile("(?i)(?:\\A|[^A-Za-z0-9])(?:pk|rk|sk|rs|whsec|wgt)_");

    private PaymosRedactor() {
    }

    /** Paymos Merchant API key role determined by prefix. */
    public enum KeyRole {
        PAYMENT("Payment"),
        PAYOUT("Payout");

        private final String displayName;

        KeyRole(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    /** Paymos environment determined purely by credential prefix on {@code https://api.paymos.io}. */
    public enum KeyEnvironment {
        LIVE("Live"),
        SANDBOX("Sandbox");

        private final String displayName;

        KeyEnvironment(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    /** Validated metadata parsed from a Paymos Merchant API key. */
    public record KeyMetadata(KeyRole role, KeyEnvironment environment, String maskedKey) {
    }

    private enum AuthSchemeKind {
        BEARER, BASIC, TOKEN, HMAC
    }

    private record AuthSchemeMatch(AuthSchemeKind kind, int length) {
    }

    private record MappedView(int[] cps, int[] origStarts, int[] origEnds) {
    }

    private record MappedDecodeResult(MappedView view, boolean changed) {
    }

    private record BuildViewsResult(List<MappedView> views, boolean exceededDepth) {
    }

    private record Span(int start, int end) {
    }

    private record KmpPattern(int[] cps, int[] lps) {
    }

    // -------------------------------------------------------------------------
    // Credential classification, validation, and masking
    // -------------------------------------------------------------------------

    /**
     * Validates and classifies a Paymos Merchant API key ({@code pk_live_*}, {@code pk_test_*},
     * {@code rk_live_*}, {@code rk_test_*}). Rejects widget keys ({@code wgt_*}), uppercase
     * prefixes, whitespace, colons, control characters, and lone UTF-16 surrogates.
     */
    public static KeyMetadata classifyApiKey(String apiKey) {
        if (apiKey == null || apiKey.isEmpty()) {
            throw new IllegalArgumentException("API key is required.");
        }
        if (apiKey.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API key exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(apiKey)
                || containsUnpairedSurrogate(apiKey)
                || !isPrintableAsciiOnly(apiKey)
                || apiKey.indexOf(':') >= 0) {
            throw new IllegalArgumentException(
                    "API key must contain printable ASCII characters without ':', whitespace, or controls.");
        }
        if (startsWithAsciiCi(apiKey, 0, "wgt_")) {
            throw new IllegalArgumentException(
                    "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests.");
        }
        var matcher = API_KEY_PATTERN.matcher(apiKey);
        if (!matcher.matches()) {
            throw new IllegalArgumentException(
                    "API key must use a strict lowercase prefix: 'pk_live_', 'pk_test_', 'rk_live_', or 'rk_test_'.");
        }
        KeyRole role = "pk".equals(matcher.group(1)) ? KeyRole.PAYMENT : KeyRole.PAYOUT;
        KeyEnvironment env = "live".equals(matcher.group(2)) ? KeyEnvironment.LIVE : KeyEnvironment.SANDBOX;
        return new KeyMetadata(role, env, maskKey(apiKey));
    }

    /** Validates a Paymos Merchant API signing secret ({@code sk_live_*} or {@code sk_test_*}) without echoing it. */
    public static KeyEnvironment validateApiSecret(String apiSecret) {
        if (apiSecret == null || apiSecret.isEmpty()) {
            throw new IllegalArgumentException("API secret is required.");
        }
        if (apiSecret.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API secret exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(apiSecret)
                || containsUnpairedSurrogate(apiSecret)
                || !isPrintableAsciiOnly(apiSecret)) {
            throw new IllegalArgumentException(
                    "API secret must contain printable non-whitespace ASCII characters without controls.");
        }
        var matcher = API_SECRET_PATTERN.matcher(apiSecret);
        if (!matcher.matches()) {
            throw new IllegalArgumentException(
                    "API secret must use a strict lowercase prefix: 'sk_live_' or 'sk_test_'.");
        }
        return "live".equals(matcher.group(1)) ? KeyEnvironment.LIVE : KeyEnvironment.SANDBOX;
    }

    /** Validates that {@code apiKey} and {@code apiSecret} are valid and share the same environment. */
    public static KeyMetadata validateCredentialPair(String apiKey, String apiSecret) {
        KeyMetadata meta = classifyApiKey(apiKey);
        KeyEnvironment secretEnv = validateApiSecret(apiSecret);
        if (meta.environment() != secretEnv) {
            throw new IllegalArgumentException(
                    "API key and API secret environments must match (live with sk_live_, test with sk_test_).");
        }
        return meta;
    }

    /** Validates a Paymos webhook signing secret ({@code whsec_<printable-ascii>}). */
    public static String validateWebhookSecret(String secret) {
        if (!isValidWebhookSecret(secret)) {
            throw new IllegalArgumentException(
                    "Webhook secret must match whsec_<printable-ascii> without whitespace or controls.");
        }
        return secret;
    }

    /** Returns {@code true} iff {@code secret} is a valid lowercase {@code whsec_*} signing secret. */
    public static boolean isValidWebhookSecret(String secret) {
        return secret != null
                && !secret.isEmpty()
                && secret.length() <= MAX_CREDENTIAL_LENGTH
                && !containsWhitespaceOrControl(secret)
                && !containsUnpairedSurrogate(secret)
                && WEBHOOK_SECRET_PATTERN.matcher(secret).matches();
    }

    /**
     * Returns a log-safe masked representation of a Paymos key (e.g. {@code pk_test_****}).
     * Fails closed with {@code "(invalid)"} if controls or lone surrogates are present, and never
     * leaks short ({@code <= 4}-char) non-prefixed secrets.
     */
    public static String maskKey(String key) {
        if (key == null || key.trim().isEmpty()) {
            return "(not configured)";
        }
        if (containsControlChar(key) || containsUnpairedSurrogate(key)) {
            return "(invalid)";
        }
        String scrubbed = scrubControlChars(key).trim();
        if (scrubbed.isEmpty()) {
            return "(not configured)";
        }
        for (String prefix : CREDENTIAL_PREFIXES) {
            if (startsWithAsciiCi(scrubbed, 0, prefix)) {
                return scrubbed.substring(0, prefix.length()) + "****";
            }
        }
        if (scrubbed.length() <= 4) {
            return "****";
        }
        int prefixLen = 4;
        if (Character.isHighSurrogate(scrubbed.charAt(prefixLen - 1))) {
            prefixLen--;
        }
        return prefixLen == 0 ? "****" : scrubbed.substring(0, prefixLen) + "****";
    }

    // -------------------------------------------------------------------------
    // Character / prefix predicates & O(N) ANSI/control scrubber
    // -------------------------------------------------------------------------

    /** Returns {@code true} if {@code value} contains an anchored Paymos credential prefix. */
    public static boolean containsAnchoredSecretPrefix(String value) {
        return value != null && !value.isEmpty() && ANCHORED_SECRET_PREFIX_PATTERN.matcher(value).find();
    }

    /**
     * Returns {@code true} if {@code value} contains a separator-anchored short Paymos credential
     * prefix ({@code pk_}, {@code rk_}, {@code sk_}, {@code rs_}, {@code whsec_}, {@code wgt_}),
     * while allowing English IDs such as {@code inv_orders_live_1}, {@code task_live_1}, and
     * {@code orders_live_1}.
     */
    public static boolean containsAnchoredShortKeyPrefix(String value) {
        return value != null && !value.isEmpty() && ANCHORED_SHORT_KEY_PREFIX_PATTERN.matcher(value).find();
    }

    /** Returns {@code true} if {@code value} contains C0, DEL, C1, or Unicode line/paragraph controls. */
    public static boolean containsControlChar(String value) {
        if (value == null) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i < len; i++) {
            if (isDisallowedControlCode(value.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    /** Returns {@code true} if {@code value} contains any unpaired UTF-16 high or low surrogate. */
    public static boolean containsUnpairedSurrogate(String value) {
        if (value == null) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= len || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    return true;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return true;
            }
        }
        return false;
    }

    /** Returns {@code true} if {@code value} contains whitespace or any disallowed control character. */
    public static boolean containsWhitespaceOrControl(String value) {
        if (value == null) {
            return false;
        }
        int len = value.length();
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (c == ' ' || isDisallowedControlCode(c) || Character.isWhitespace(c)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Strips 7-bit and 8-bit C1 ANSI ECMA-48 escape sequences (CSI, bounded OSC/DCS/SOS/PM/APC,
     * nF ESC, 2-byte ESC), lone UTF-16 surrogates, and C0/DEL/C1/line-separator control characters
     * in strict {@code O(N)} time.
     */
    public static String scrubControlChars(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        int len = text.length();
        StringBuilder out = new StringBuilder(len);
        BoundedStringTermScanner oscScanner = new BoundedStringTermScanner(true);
        BoundedStringTermScanner stScanner = new BoundedStringTermScanner(false);
        int i = 0;
        while (i < len) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(text.charAt(i + 1))) {
                    out.append(c).append(text.charAt(i + 1));
                    i += 2;
                } else {
                    i++;
                }
            } else if (Character.isLowSurrogate(c)) {
                i++;
            } else if (isAnsiIntroducerCode(c)) {
                int nextIdx = skipAnsiSequenceInString(text, len, i, oscScanner, stScanner);
                i = nextIdx > i ? nextIdx : i + 1;
            } else if (c == '\r' || c == '\n' || c == '\t' || c == '\u2028' || c == '\u2029') {
                out.append(' ');
                i++;
            } else if (!isDisallowedControlCode(c)) {
                out.append(c);
                i++;
            } else {
                i++;
            }
        }
        return out.toString();
    }

    // -------------------------------------------------------------------------
    // Public redaction & display sanitization API
    // -------------------------------------------------------------------------

    /** Returns bounded multi-pass decoded text variants (raw + percent/JSON/Unicode escapes). */
    public static List<String> decodeEscapedVariants(String text) {
        if (text == null || text.isEmpty()) {
            return List.of();
        }
        BuildViewsResult built = buildMappedViews(text);
        List<String> out = new ArrayList<>(built.views().size());
        for (MappedView v : built.views()) {
            out.add(codePointsToString(v.cps()));
        }
        return Collections.unmodifiableList(out);
    }

    /** Redacts Paymos credentials, auth tokens, webhook {@code v1=} signatures, and explicit secrets in {@code O(N)} time. */
    public static String redact(String text, String... explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        if (explicitSecrets == null || explicitSecrets.length == 0) {
            return redact(text, List.of());
        }
        List<String> list = new ArrayList<>(explicitSecrets.length);
        for (String s : explicitSecrets) {
            if (s != null && !s.isEmpty()) {
                list.add(s);
            }
        }
        return redact(text, list);
    }

    /**
     * Redacts Paymos credentials, auth tokens, webhook {@code v1=} signatures, and explicit secrets
     * in strictly linear {@code O(N)} time. Fails closed to {@value #REDACTED} if deeply nested
     * escape evasion ({@code > 6} passes) or residual sensitive material remains on post-check.
     */
    public static String redact(String text, Collection<String> explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        List<KmpPattern> expanded = expandExplicitSecrets(explicitSecrets);
        BuildViewsResult built = buildMappedViews(text);
        if (built.exceededDepth()) {
            return REDACTED;
        }
        BuildViewsResult allViewsRes = appendControlStrippedViews(built.views());
        if (allViewsRes.exceededDepth()) {
            return REDACTED;
        }
        List<Span> spans = collectAllSpansAcrossViews(allViewsRes.views(), expanded);
        if (spans.isEmpty()) {
            return text;
        }
        String result = applySpans(text, spans);
        BuildViewsResult checkBuilt = buildMappedViews(result);
        if (checkBuilt.exceededDepth()) {
            return REDACTED;
        }
        BuildViewsResult checkAllRes = appendControlStrippedViews(checkBuilt.views());
        if (checkAllRes.exceededDepth()) {
            return REDACTED;
        }
        List<Span> residual = collectAllSpansAcrossViews(checkAllRes.views(), expanded);
        return residual.isEmpty() ? result : REDACTED;
    }

    /**
     * Redacts secrets BEFORE stripping ANSI/control characters and lone surrogates, then runs a
     * post-scrub redaction pass for safe single-line logs, errors, and RFC 9457 Problem Details.
     */
    public static String sanitizeForDisplay(String text, String... explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        List<String> list = explicitSecrets == null ? List.of() : Arrays.asList(explicitSecrets);
        return sanitizeForDisplay(text, list);
    }

    /**
     * Redacts secrets BEFORE stripping ANSI/control characters and lone surrogates, then runs a
     * post-scrub redaction pass for safe single-line logs, errors, and RFC 9457 Problem Details.
     */
    public static String sanitizeForDisplay(String text, Collection<String> explicitSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String preRedacted = redact(text, explicitSecrets);
        String scrubbed = scrubControlChars(preRedacted);
        return redact(scrubbed, explicitSecrets).trim();
    }

    /**
     * Redacts secrets, scrubs controls/surrogates, and safely truncates to at most {@code maxLen}
     * UTF-16 code units without ever splitting {@value #REDACTED} or UTF-16 surrogate pairs.
     */
    public static String redactAndTruncate(String text, int maxLen, String... explicitSecrets) {
        List<String> list = explicitSecrets == null ? List.of() : Arrays.asList(explicitSecrets);
        return redactAndTruncate(text, maxLen, list, "...");
    }

    /**
     * Redacts secrets, scrubs controls/surrogates, and safely truncates to at most {@code maxLen}
     * UTF-16 code units without ever splitting {@value #REDACTED} or UTF-16 surrogate pairs.
     */
    public static String redactAndTruncate(
            String text,
            int maxLen,
            Collection<String> explicitSecrets,
            String ellipsis
    ) {
        if (maxLen < 0) {
            throw new IllegalArgumentException("maxLen must be a non-negative integer.");
        }
        if (ellipsis == null) {
            throw new IllegalArgumentException("ellipsis must not be null.");
        }
        if (containsUnpairedSurrogate(ellipsis)) {
            throw new IllegalArgumentException("ellipsis must not contain unpaired UTF-16 surrogates.");
        }
        if (maxLen == 0 || text == null || text.isEmpty()) {
            return "";
        }
        String sanitized = sanitizeForDisplay(text, explicitSecrets);
        if (sanitized.length() <= maxLen) {
            return sanitized;
        }
        String cleanEllipsis = scrubControlChars(ellipsis);
        String effEllipsis = cleanEllipsis.length() <= maxLen ? cleanEllipsis : "";
        int cut = maxLen - effEllipsis.length();
        int markerLen = REDACTED.length();
        int searchPos = 0;
        while (true) {
            int found = sanitized.indexOf(REDACTED, searchPos);
            if (found < 0 || found >= cut) {
                break;
            }
            if (cut < found + markerLen) {
                cut = found;
                break;
            }
            searchPos = found + markerLen;
        }
        if (!effEllipsis.isEmpty()) {
            while (cut > 0 && sanitized.charAt(cut - 1) == ' ') {
                cut--;
            }
        }
        if (cut > 0 && Character.isHighSurrogate(sanitized.charAt(cut - 1))) {
            cut--;
        }
        return sanitized.substring(0, cut) + effEllipsis;
    }

    // -------------------------------------------------------------------------
    // Strict O(N) ECMA-48 ANSI escape sequence scanners
    // -------------------------------------------------------------------------

    private static boolean isAnsiIntroducerCode(int cp) {
        return cp == 0x1b || cp == 0x9b || cp == 0x9d || cp == 0x90 || cp == 0x98 || cp == 0x9e || cp == 0x9f;
    }

    /**
     * Strictly {@code O(N)} amortized monotonic terminator scanner for bounded OSC / DCS / SOS / PM /
     * APC payloads ({@code <= MAX_ANSI_STRING_PAYLOAD_LEN} codepoints, stopping at {@code \r}/{@code \n}).
     * Every index is visited at most once across an entire input string even under adversarial
     * repeated {@code "\u001b]"} or {@code "\u009d"} floods.
     */
    private static final class BoundedStringTermScanner {
        private final boolean allowBel;
        private int foundStart = -1;
        private int foundEnd = -1;
        private int lineEnd = -1;
        private int noTermUntil = 0;

        BoundedStringTermScanner(boolean allowBel) {
            this.allowBel = allowBel;
        }

        int findEndInString(String text, int len, int contentStart) {
            if (foundStart >= contentStart) {
                return (foundStart - contentStart <= MAX_ANSI_STRING_PAYLOAD_LEN) ? foundEnd : -1;
            }
            if (contentStart < lineEnd) {
                return -1;
            }
            int limit = Math.min(len, contentStart + MAX_ANSI_STRING_PAYLOAD_LEN);
            int j = Math.max(contentStart, noTermUntil);
            while (j < limit) {
                int oc = text.charAt(j);
                if (oc == '\r' || oc == '\n') {
                    lineEnd = j;
                    noTermUntil = j + 1;
                    return -1;
                }
                if ((allowBel && oc == 0x07) || oc == 0x9c) {
                    foundStart = j;
                    foundEnd = j + 1;
                    noTermUntil = foundEnd;
                    return foundEnd;
                }
                if (oc == 0x1b && j + 1 < len && text.charAt(j + 1) == '\\') {
                    foundStart = j;
                    foundEnd = j + 2;
                    noTermUntil = foundEnd;
                    return foundEnd;
                }
                j++;
            }
            if (j == len) {
                lineEnd = len;
                noTermUntil = len;
            } else {
                noTermUntil = j;
            }
            return -1;
        }

        int findEndInCps(int[] cps, int len, int contentStart) {
            if (foundStart >= contentStart) {
                return (foundStart - contentStart <= MAX_ANSI_STRING_PAYLOAD_LEN) ? foundEnd : -1;
            }
            if (contentStart < lineEnd) {
                return -1;
            }
            int limit = Math.min(len, contentStart + MAX_ANSI_STRING_PAYLOAD_LEN);
            int j = Math.max(contentStart, noTermUntil);
            while (j < limit) {
                int oc = cps[j];
                if (oc == '\r' || oc == '\n') {
                    lineEnd = j;
                    noTermUntil = j + 1;
                    return -1;
                }
                if ((allowBel && oc == 0x07) || oc == 0x9c) {
                    foundStart = j;
                    foundEnd = j + 1;
                    noTermUntil = foundEnd;
                    return foundEnd;
                }
                if (oc == 0x1b && j + 1 < len && cps[j + 1] == '\\') {
                    foundStart = j;
                    foundEnd = j + 2;
                    noTermUntil = foundEnd;
                    return foundEnd;
                }
                j++;
            }
            if (j == len) {
                lineEnd = len;
                noTermUntil = len;
            } else {
                noTermUntil = j;
            }
            return -1;
        }
    }

    private static int skipAnsiSequenceInString(
            String text,
            int len,
            int i,
            BoundedStringTermScanner oscScanner,
            BoundedStringTermScanner stScanner
    ) {
        int cp = text.charAt(i);
        if (cp == 0x1b) {
            if (i + 1 >= len) {
                return i + 1;
            }
            int nxt = text.charAt(i + 1);
            if (nxt == '[') {
                int j = i + 2;
                while (j < len && text.charAt(j) >= 0x30 && text.charAt(j) <= 0x3f) {
                    j++;
                }
                while (j < len && text.charAt(j) >= 0x20 && text.charAt(j) <= 0x2f) {
                    j++;
                }
                return (j < len && text.charAt(j) >= 0x40 && text.charAt(j) <= 0x7e) ? j + 1 : i + 1;
            }
            if (nxt == ']') {
                int termEnd = oscScanner.findEndInString(text, len, i + 2);
                return termEnd > 0 ? termEnd : i + 1;
            }
            if (nxt == 'P' || nxt == 'X' || nxt == '^' || nxt == '_') {
                int termEnd = stScanner.findEndInString(text, len, i + 2);
                return termEnd > 0 ? termEnd : i + 1;
            }
            if (nxt >= 0x20 && nxt <= 0x2f) {
                int j = i + 1;
                while (j < len && text.charAt(j) >= 0x20 && text.charAt(j) <= 0x2f) {
                    j++;
                }
                return (j < len && text.charAt(j) >= 0x30 && text.charAt(j) <= 0x7e) ? j + 1 : i + 1;
            }
            if (nxt >= 0x30 && nxt <= 0x7e) {
                return i + 2;
            }
            return i + 1;
        }
        if (cp == 0x9b) {
            int j = i + 1;
            while (j < len && text.charAt(j) >= 0x30 && text.charAt(j) <= 0x3f) {
                j++;
            }
            while (j < len && text.charAt(j) >= 0x20 && text.charAt(j) <= 0x2f) {
                j++;
            }
            return (j < len && text.charAt(j) >= 0x40 && text.charAt(j) <= 0x7e) ? j + 1 : i + 1;
        }
        if (cp == 0x9d) {
            int termEnd = oscScanner.findEndInString(text, len, i + 1);
            return termEnd > 0 ? termEnd : i + 1;
        }
        if (cp == 0x90 || cp == 0x98 || cp == 0x9e || cp == 0x9f) {
            int termEnd = stScanner.findEndInString(text, len, i + 1);
            return termEnd > 0 ? termEnd : i + 1;
        }
        return i + 1;
    }

    private static int skipAnsiSequenceInCps(
            int[] cps,
            int len,
            int i,
            BoundedStringTermScanner oscScanner,
            BoundedStringTermScanner stScanner
    ) {
        int cp = cps[i];
        if (cp == 0x1b) {
            if (i + 1 >= len) {
                return i + 1;
            }
            int nxt = cps[i + 1];
            if (nxt == '[') {
                int j = i + 2;
                while (j < len && cps[j] >= 0x30 && cps[j] <= 0x3f) {
                    j++;
                }
                while (j < len && cps[j] >= 0x20 && cps[j] <= 0x2f) {
                    j++;
                }
                return (j < len && cps[j] >= 0x40 && cps[j] <= 0x7e) ? j + 1 : i + 1;
            }
            if (nxt == ']') {
                int termEnd = oscScanner.findEndInCps(cps, len, i + 2);
                return termEnd > 0 ? termEnd : i + 1;
            }
            if (nxt == 'P' || nxt == 'X' || nxt == '^' || nxt == '_') {
                int termEnd = stScanner.findEndInCps(cps, len, i + 2);
                return termEnd > 0 ? termEnd : i + 1;
            }
            if (nxt >= 0x20 && nxt <= 0x2f) {
                int j = i + 1;
                while (j < len && cps[j] >= 0x20 && cps[j] <= 0x2f) {
                    j++;
                }
                return (j < len && cps[j] >= 0x30 && cps[j] <= 0x7e) ? j + 1 : i + 1;
            }
            if (nxt >= 0x30 && nxt <= 0x7e) {
                return i + 2;
            }
            return i + 1;
        }
        if (cp == 0x9b) {
            int j = i + 1;
            while (j < len && cps[j] >= 0x30 && cps[j] <= 0x3f) {
                j++;
            }
            while (j < len && cps[j] >= 0x20 && cps[j] <= 0x2f) {
                j++;
            }
            return (j < len && cps[j] >= 0x40 && cps[j] <= 0x7e) ? j + 1 : i + 1;
        }
        if (cp == 0x9d) {
            int termEnd = oscScanner.findEndInCps(cps, len, i + 1);
            return termEnd > 0 ? termEnd : i + 1;
        }
        if (cp == 0x90 || cp == 0x98 || cp == 0x9e || cp == 0x9f) {
            int termEnd = stScanner.findEndInCps(cps, len, i + 1);
            return termEnd > 0 ? termEnd : i + 1;
        }
        return i + 1;
    }

    // -------------------------------------------------------------------------
    // Multi-pass mapped escape decoding & control-stripped views
    // -------------------------------------------------------------------------

    private static final class IntBuf {
        private int[] data;
        private int size;

        IntBuf(int initialCapacity) {
            this.data = new int[Math.max(initialCapacity, 8)];
        }

        void add(int v) {
            if (size == data.length) {
                data = Arrays.copyOf(data, data.length + (data.length >>> 1) + 8);
            }
            data[size++] = v;
        }

        int[] toArray() {
            return Arrays.copyOf(data, size);
        }
    }

    private static MappedView toInitialMappedView(String text) {
        int len = text.length();
        IntBuf cps = new IntBuf(len);
        IntBuf starts = new IntBuf(len);
        IntBuf ends = new IntBuf(len);
        int i = 0;
        while (i < len) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c) && i + 1 < len && Character.isLowSurrogate(text.charAt(i + 1))) {
                cps.add(Character.toCodePoint(c, text.charAt(i + 1)));
                starts.add(i);
                ends.add(i + 2);
                i += 2;
            } else {
                cps.add(c);
                starts.add(i);
                ends.add(i + 1);
                i++;
            }
        }
        return new MappedView(cps.toArray(), starts.toArray(), ends.toArray());
    }

    private static BuildViewsResult buildMappedViews(String text) {
        MappedView initial = toInitialMappedView(text);
        if (text.indexOf('\\') < 0 && text.indexOf('%') < 0) {
            return new BuildViewsResult(List.of(initial), false);
        }
        List<MappedView> views = new ArrayList<>(MAX_DECODE_PASSES + 1);
        views.add(initial);
        boolean exceeded = appendDecodedPasses(initial, views);
        return new BuildViewsResult(views, exceeded);
    }

    private static boolean appendDecodedPasses(MappedView startView, List<MappedView> outViews) {
        MappedView current = startView;
        for (int pass = 0; pass < MAX_DECODE_PASSES; pass++) {
            if (!hasDecodableEscape(current.cps())) {
                return false;
            }
            MappedDecodeResult nextRes = decodeOneMappedPass(current);
            if (!nextRes.changed() || Arrays.equals(nextRes.view().cps(), current.cps())) {
                return false;
            }
            outViews.add(nextRes.view());
            current = nextRes.view();
        }
        if (hasDecodableEscape(current.cps())) {
            MappedDecodeResult probe = decodeOneMappedPass(current);
            if (probe.changed() && !Arrays.equals(probe.view().cps(), current.cps())) {
                return true;
            }
        }
        return false;
    }

    private static BuildViewsResult appendControlStrippedViews(List<MappedView> views) {
        List<MappedView> out = new ArrayList<>(views.size() * 3);
        for (MappedView v : views) {
            out.add(v);
            boolean hasAnsi = hasAnsiIntroducer(v.cps());
            MappedView ansiView = null;
            if (hasAnsi) {
                MappedView av = buildAnsiOnlyStrippedView(v);
                if (!Arrays.equals(av.cps(), v.cps())) {
                    out.add(av);
                    ansiView = av;
                    if (appendDecodedPasses(av, out)) {
                        return new BuildViewsResult(out, true);
                    }
                }
            }
            if (hasStrippableSpliceChar(v.cps())) {
                MappedView cv = buildControlStrippedView(v);
                if (!Arrays.equals(cv.cps(), v.cps())
                        && (ansiView == null || !Arrays.equals(cv.cps(), ansiView.cps()))) {
                    out.add(cv);
                    if (appendDecodedPasses(cv, out)) {
                        return new BuildViewsResult(out, true);
                    }
                }
                if (hasAnsi) {
                    MappedView bv = buildBareControlStrippedView(v);
                    if (!Arrays.equals(bv.cps(), v.cps())
                            && !Arrays.equals(bv.cps(), cv.cps())
                            && (ansiView == null || !Arrays.equals(bv.cps(), ansiView.cps()))) {
                        out.add(bv);
                        if (appendDecodedPasses(bv, out)) {
                            return new BuildViewsResult(out, true);
                        }
                    }
                    MappedView csiBare = buildCsiAndBareControlStrippedView(v);
                    if (!Arrays.equals(csiBare.cps(), v.cps())
                            && !Arrays.equals(csiBare.cps(), cv.cps())
                            && !Arrays.equals(csiBare.cps(), bv.cps())
                            && (ansiView == null || !Arrays.equals(csiBare.cps(), ansiView.cps()))) {
                        out.add(csiBare);
                        if (appendDecodedPasses(csiBare, out)) {
                            return new BuildViewsResult(out, true);
                        }
                    }
                    MappedView rawCtrl = buildSingleCharControlStrippedView(v);
                    if (!Arrays.equals(rawCtrl.cps(), v.cps())
                            && !Arrays.equals(rawCtrl.cps(), cv.cps())
                            && !Arrays.equals(rawCtrl.cps(), bv.cps())
                            && !Arrays.equals(rawCtrl.cps(), csiBare.cps())
                            && (ansiView == null || !Arrays.equals(rawCtrl.cps(), ansiView.cps()))) {
                        out.add(rawCtrl);
                        if (appendDecodedPasses(rawCtrl, out)) {
                            return new BuildViewsResult(out, true);
                        }
                    }
                }
            }
        }
        return new BuildViewsResult(out, false);
    }

    private static boolean hasAnsiIntroducer(int[] cps) {
        for (int cp : cps) {
            if (isAnsiIntroducerCode(cp)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasStrippableSpliceChar(int[] cps) {
        for (int cp : cps) {
            if (isStrippableControlCode(cp) || isLoneSurrogateCode(cp)) {
                return true;
            }
        }
        return false;
    }

    private static MappedView buildAnsiOnlyStrippedView(MappedView view) {
        int[] cps = view.cps();
        int[] os = view.origStarts();
        int[] oe = view.origEnds();
        int len = cps.length;
        IntBuf outCps = new IntBuf(len);
        IntBuf outStarts = new IntBuf(len);
        IntBuf outEnds = new IntBuf(len);
        BoundedStringTermScanner oscScanner = new BoundedStringTermScanner(true);
        BoundedStringTermScanner stScanner = new BoundedStringTermScanner(false);
        int i = 0;
        while (i < len) {
            int cp = cps[i];
            if (isAnsiIntroducerCode(cp)) {
                int nextIdx = skipAnsiSequenceInCps(cps, len, i, oscScanner, stScanner);
                i = nextIdx > i ? nextIdx : i + 1;
            } else {
                outCps.add(cp);
                outStarts.add(os[i]);
                outEnds.add(oe[i]);
                i++;
            }
        }
        return new MappedView(outCps.toArray(), outStarts.toArray(), outEnds.toArray());
    }

    private static MappedView buildControlStrippedView(MappedView view) {
        int[] cps = view.cps();
        int[] os = view.origStarts();
        int[] oe = view.origEnds();
        int len = cps.length;
        IntBuf outCps = new IntBuf(len);
        IntBuf outStarts = new IntBuf(len);
        IntBuf outEnds = new IntBuf(len);
        BoundedStringTermScanner oscScanner = new BoundedStringTermScanner(true);
        BoundedStringTermScanner stScanner = new BoundedStringTermScanner(false);
        int i = 0;
        while (i < len) {
            int cp = cps[i];
            if (isLoneSurrogateCode(cp)) {
                i++;
            } else if (isAnsiIntroducerCode(cp)) {
                int nextIdx = skipAnsiSequenceInCps(cps, len, i, oscScanner, stScanner);
                i = nextIdx > i ? nextIdx : i + 1;
            } else if (cp == '\r' || cp == '\n' || cp == '\t' || cp == 0x2028 || cp == 0x2029) {
                outCps.add(' ');
                outStarts.add(os[i]);
                outEnds.add(oe[i]);
                i++;
            } else if (isStrippableControlCode(cp)) {
                i++;
            } else {
                outCps.add(cp);
                outStarts.add(os[i]);
                outEnds.add(oe[i]);
                i++;
            }
        }
        return new MappedView(outCps.toArray(), outStarts.toArray(), outEnds.toArray());
    }

    /**
     * Strips CSI ({@code \u001b[...}, {@code \u009b...}), nF ESC, 2-byte ESC sequences
     * (covering {@code \u001b]}, {@code \u001bP}, {@code \u001bX}, {@code \u001b^},
     * {@code \u001b_}, {@code \u001b\\}), lone surrogates, and C0/C1 controls WITHOUT swallowing
     * terminated OSC/DCS/SOS/PM/APC bodies so spliced secrets inside them are detected and redacted.
     */
    private static MappedView buildBareControlStrippedView(MappedView view) {
        int[] cps = view.cps();
        int[] os = view.origStarts();
        int[] oe = view.origEnds();
        int len = cps.length;
        IntBuf outCps = new IntBuf(len);
        IntBuf outStarts = new IntBuf(len);
        IntBuf outEnds = new IntBuf(len);
        int i = 0;
        while (i < len) {
            int cp = cps[i];
            if (isLoneSurrogateCode(cp)) {
                i++;
            } else if (cp == 0x1b) {
                if (i + 1 >= len) {
                    i++;
                } else {
                    int nxt = cps[i + 1];
                    if (nxt == '[') {
                        int j = i + 2;
                        while (j < len && cps[j] >= 0x30 && cps[j] <= 0x3f) {
                            j++;
                        }
                        while (j < len && cps[j] >= 0x20 && cps[j] <= 0x2f) {
                            j++;
                        }
                        i = (j < len && cps[j] >= 0x40 && cps[j] <= 0x7e) ? j + 1 : i + 1;
                    } else if (nxt >= 0x20 && nxt <= 0x2f) {
                        int j = i + 1;
                        while (j < len && cps[j] >= 0x20 && cps[j] <= 0x2f) {
                            j++;
                        }
                        i = (j < len && cps[j] >= 0x30 && cps[j] <= 0x7e) ? j + 1 : i + 1;
                    } else if (nxt >= 0x30 && nxt <= 0x7e) {
                        i += 2;
                    } else {
                        i++;
                    }
                }
            } else if (cp == 0x9b) {
                int j = i + 1;
                while (j < len && cps[j] >= 0x30 && cps[j] <= 0x3f) {
                    j++;
                }
                while (j < len && cps[j] >= 0x20 && cps[j] <= 0x2f) {
                    j++;
                }
                i = (j < len && cps[j] >= 0x40 && cps[j] <= 0x7e) ? j + 1 : i + 1;
            } else if (isStrippableControlCode(cp)) {
                i++;
            } else if (cp == '\r' || cp == '\n' || cp == '\t' || cp == 0x2028 || cp == 0x2029) {
                outCps.add(' ');
                outStarts.add(os[i]);
                outEnds.add(oe[i]);
                i++;
            } else {
                outCps.add(cp);
                outStarts.add(os[i]);
                outEnds.add(oe[i]);
                i++;
            }
        }
        return new MappedView(outCps.toArray(), outStarts.toArray(), outEnds.toArray());
    }

    /**
     * Strips 7-bit/8-bit CSI, nF ESC, string-control introducers/ST ({@code \u001b]}, {@code \u001bP},
     * {@code \u001bX}, {@code \u001b^}, {@code \u001b_}, {@code \u001b\\}), lone surrogates, and bare
     * C0/C1 controls WITHOUT swallowing arbitrary {@code \u001b[0x30..0x7e]} ASCII characters, catching
     * combined bare-ESC + CSI splices such as {@code s\u001bk\u001b[0m_test_*}.
     */
    private static MappedView buildCsiAndBareControlStrippedView(MappedView view) {
        int[] cps = view.cps();
        int[] os = view.origStarts();
        int[] oe = view.origEnds();
        int len = cps.length;
        IntBuf outCps = new IntBuf(len);
        IntBuf outStarts = new IntBuf(len);
        IntBuf outEnds = new IntBuf(len);
        int i = 0;
        while (i < len) {
            int cp = cps[i];
            if (isLoneSurrogateCode(cp)) {
                i++;
            } else if (cp == 0x1b) {
                if (i + 1 >= len) {
                    i++;
                } else {
                    int nxt = cps[i + 1];
                    if (nxt == '[') {
                        int j = i + 2;
                        while (j < len && cps[j] >= 0x30 && cps[j] <= 0x3f) {
                            j++;
                        }
                        while (j < len && cps[j] >= 0x20 && cps[j] <= 0x2f) {
                            j++;
                        }
                        i = (j < len && cps[j] >= 0x40 && cps[j] <= 0x7e) ? j + 1 : i + 1;
                    } else if (nxt >= 0x20 && nxt <= 0x2f) {
                        int j = i + 1;
                        while (j < len && cps[j] >= 0x20 && cps[j] <= 0x2f) {
                            j++;
                        }
                        i = (j < len && cps[j] >= 0x30 && cps[j] <= 0x7e) ? j + 1 : i + 1;
                    } else if (nxt == ']' || nxt == 'P' || nxt == 'X' || nxt == '^' || nxt == '_' || nxt == '\\') {
                        i += 2;
                    } else {
                        i++;
                    }
                }
            } else if (cp == 0x9b) {
                int j = i + 1;
                while (j < len && cps[j] >= 0x30 && cps[j] <= 0x3f) {
                    j++;
                }
                while (j < len && cps[j] >= 0x20 && cps[j] <= 0x2f) {
                    j++;
                }
                i = (j < len && cps[j] >= 0x40 && cps[j] <= 0x7e) ? j + 1 : i + 1;
            } else if (isStrippableControlCode(cp)) {
                i++;
            } else if (cp == '\r' || cp == '\n' || cp == '\t' || cp == 0x2028 || cp == 0x2029) {
                outCps.add(' ');
                outStarts.add(os[i]);
                outEnds.add(oe[i]);
                i++;
            } else {
                outCps.add(cp);
                outStarts.add(os[i]);
                outEnds.add(oe[i]);
                i++;
            }
        }
        return new MappedView(outCps.toArray(), outStarts.toArray(), outEnds.toArray());
    }

    /**
     * Strips ONLY single C0/C1 control codepoints and lone surrogates (catching bare
     * {@code \u001b} splices immediately before ASCII letters such as {@code s\u001bk_test_*}).
     */
    private static MappedView buildSingleCharControlStrippedView(MappedView view) {
        int[] cps = view.cps();
        int[] os = view.origStarts();
        int[] oe = view.origEnds();
        int len = cps.length;
        IntBuf outCps = new IntBuf(len);
        IntBuf outStarts = new IntBuf(len);
        IntBuf outEnds = new IntBuf(len);
        for (int i = 0; i < len; i++) {
            int cp = cps[i];
            if (isLoneSurrogateCode(cp) || isStrippableControlCode(cp)) {
                continue;
            }
            if (cp == '\r' || cp == '\n' || cp == '\t' || cp == 0x2028 || cp == 0x2029) {
                outCps.add(' ');
                outStarts.add(os[i]);
                outEnds.add(oe[i]);
            } else {
                outCps.add(cp);
                outStarts.add(os[i]);
                outEnds.add(oe[i]);
            }
        }
        return new MappedView(outCps.toArray(), outStarts.toArray(), outEnds.toArray());
    }

    private static boolean isValidPercentAt(int[] cps, int i) {
        return i + 2 < cps.length && cps[i] == '%' && isHexCode(cps[i + 1]) && isHexCode(cps[i + 2]);
    }

    private static boolean isNHexAt(int[] cps, int start, int count) {
        if (start + count > cps.length) {
            return false;
        }
        for (int k = start; k < start + count; k++) {
            if (!isHexCode(cps[k])) {
                return false;
            }
        }
        return true;
    }

    private static int parseHexInt(int[] cps, int start, int count) {
        int acc = 0;
        for (int k = start; k < start + count; k++) {
            acc = (acc << 4) | hexValue(cps[k]);
        }
        return acc;
    }

    private static long parseBracedUnicode(int[] cps, int braceIdx) {
        int len = cps.length;
        if (braceIdx >= len || cps[braceIdx] != '{') {
            return -1L;
        }
        int p = braceIdx + 1;
        boolean sawZero = false;
        while (p < len && cps[p] == '0') {
            sawZero = true;
            p++;
        }
        int sigStart = p;
        int sigDigits = 0;
        while (p < len && sigDigits < 6 && isHexCode(cps[p])) {
            p++;
            sigDigits++;
        }
        if ((!sawZero && sigDigits == 0) || p >= len || cps[p] != '}') {
            return -1L;
        }
        int cp = sigDigits == 0 ? 0 : parseHexInt(cps, sigStart, sigDigits);
        if (cp > 0x10ffff) {
            return -1L;
        }
        return (((long) p) << 32) | (cp & 0xffffffffL);
    }

    private static int parse8HexUnicode(int[] cps, int start) {
        if (!isNHexAt(cps, start, 8)) {
            return -1;
        }
        if (cps[start] != '0' || cps[start + 1] != '0') {
            return -1;
        }
        int cp = parseHexInt(cps, start + 2, 6);
        return cp > 0x10ffff ? -1 : cp;
    }

    private static boolean isJsonControlEscapeChar(int cp) {
        return cp == 'n' || cp == 'r' || cp == 't' || cp == 'b' || cp == 'f';
    }

    private static int jsonControlEscapeValue(int cp) {
        return switch (cp) {
            case 'n' -> '\n';
            case 'r' -> '\r';
            case 't' -> '\t';
            case 'b' -> '\b';
            case 'f' -> '\f';
            default -> -1;
        };
    }

    private static boolean hasDecodableEscape(int[] cps) {
        int len = cps.length;
        for (int i = 0; i < len; i++) {
            int cp = cps[i];
            if (cp == '%' && isValidPercentAt(cps, i)) {
                return true;
            }
            if (cp == '\\' && i + 1 < len) {
                int nxt = cps[i + 1];
                if (nxt == '/' || nxt == '"' || nxt == '\'' || isJsonControlEscapeChar(nxt)) {
                    return true;
                }
                if ((nxt == 'x' || nxt == 'X') && isNHexAt(cps, i + 2, 2)) {
                    return true;
                }
                if (nxt == 'U' && parse8HexUnicode(cps, i + 2) >= 0) {
                    return true;
                }
                if ((nxt == 'u' || nxt == 'U') && (isNHexAt(cps, i + 2, 4) || parseBracedUnicode(cps, i + 2) >= 0L)) {
                    return true;
                }
                if (nxt == '\\' && i + 2 < len) {
                    int n2 = cps[i + 2];
                    if (n2 == '/' || n2 == '"' || n2 == '\'' || isJsonControlEscapeChar(n2)) {
                        return true;
                    }
                    if ((n2 == 'x' || n2 == 'X') && isNHexAt(cps, i + 3, 2)) {
                        return true;
                    }
                    if (n2 == 'U' && parse8HexUnicode(cps, i + 3) >= 0) {
                        return true;
                    }
                    if ((n2 == 'u' || n2 == 'U')
                            && (isNHexAt(cps, i + 3, 4) || parseBracedUnicode(cps, i + 3) >= 0L)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static MappedDecodeResult decodeOneMappedPass(MappedView view) {
        int[] cps = view.cps();
        int[] inStarts = view.origStarts();
        int[] inEnds = view.origEnds();
        int len = cps.length;

        IntBuf outCps = new IntBuf(len);
        IntBuf outStarts = new IntBuf(len);
        IntBuf outEnds = new IntBuf(len);

        boolean changed = false;
        int i = 0;
        while (i < len) {
            int ch = cps[i];
            boolean handled = false;

            // 1. Double-escaped JSON / hex / Unicode / slash / quote / control escape (left-to-right pairs)
            if (ch == '\\' && i + 2 < len && cps[i + 1] == '\\') {
                int bs = 2;
                while (i + bs < len && cps[i + bs] == '\\') {
                    bs++;
                }
                int after = i + bs;
                boolean isDoubleTarget = false;
                if (after < len) {
                    int n2 = cps[after];
                    isDoubleTarget = n2 == '/' || n2 == '"' || n2 == '\'' || isJsonControlEscapeChar(n2)
                            || ((n2 == 'x' || n2 == 'X') && isNHexAt(cps, after + 1, 2))
                            || (n2 == 'U' && parse8HexUnicode(cps, after + 1) >= 0)
                            || ((n2 == 'u' || n2 == 'U')
                            && (isNHexAt(cps, after + 1, 4) || parseBracedUnicode(cps, after + 1) >= 0L));
                }
                if (isDoubleTarget) {
                    int pairs = bs / 2;
                    for (int k = 0; k < pairs; k++) {
                        int pIdx = i + (k * 2);
                        outCps.add('\\');
                        outStarts.add(inStarts[pIdx]);
                        outEnds.add(inEnds[pIdx + 1]);
                    }
                    changed = true;
                    i += pairs * 2;
                    handled = true;
                }
            }

            // 2. Braced Unicode escape (backslash-u{000...HEX})
            if (!handled && ch == '\\' && i + 1 < len && (cps[i + 1] == 'u' || cps[i + 1] == 'U')) {
                long braced = parseBracedUnicode(cps, i + 2);
                if (braced >= 0L) {
                    int closeBrace = (int) (braced >>> 32);
                    int cp = (int) (braced & 0xffffffffL);
                    int emitted = (cp > 0x10ffff || isLoneSurrogateCode(cp)) ? 0xfffd : cp;
                    outCps.add(emitted);
                    outStarts.add(inStarts[i]);
                    outEnds.add(inEnds[closeBrace]);
                    changed = true;
                    i = closeBrace + 1;
                    handled = true;
                }
            }

            // 3a. 8-hex Unicode escape (backslash-UXXXXXXXX, decoded BEFORE 4-hex backslash-uXXXX)
            if (!handled && ch == '\\' && i + 1 < len && cps[i + 1] == 'U') {
                int cp8 = parse8HexUnicode(cps, i + 2);
                if (cp8 >= 0) {
                    int emitted = isLoneSurrogateCode(cp8) ? 0xfffd : cp8;
                    outCps.add(emitted);
                    outStarts.add(inStarts[i]);
                    outEnds.add(inEnds[i + 9]);
                    changed = true;
                    i += 10;
                    handled = true;
                }
            }

            // 3b. 4-hex Unicode escape (backslash-uXXXX with surrogate pair combining)
            if (!handled && ch == '\\' && i + 1 < len
                    && (cps[i + 1] == 'u' || cps[i + 1] == 'U')
                    && isNHexAt(cps, i + 2, 4)) {
                int codeUnit = parseHexInt(cps, i + 2, 4);
                if (codeUnit >= 0xd800 && codeUnit <= 0xdbff
                        && i + 11 < len
                        && cps[i + 6] == '\\'
                        && (cps[i + 7] == 'u' || cps[i + 7] == 'U')
                        && isNHexAt(cps, i + 8, 4)) {
                    int lowUnit = parseHexInt(cps, i + 8, 4);
                    if (lowUnit >= 0xdc00 && lowUnit <= 0xdfff) {
                        int combined = 0x10000 + ((codeUnit - 0xd800) << 10) + (lowUnit - 0xdc00);
                        outCps.add(combined);
                        outStarts.add(inStarts[i]);
                        outEnds.add(inEnds[i + 11]);
                        changed = true;
                        i += 12;
                        handled = true;
                    }
                }
                if (!handled) {
                    int emitted = isLoneSurrogateCode(codeUnit) ? 0xfffd : codeUnit;
                    outCps.add(emitted);
                    outStarts.add(inStarts[i]);
                    outEnds.add(inEnds[i + 5]);
                    changed = true;
                    i += 6;
                    handled = true;
                }
            }

            // 4. 2-hex escape \xXX
            if (!handled && ch == '\\' && i + 1 < len
                    && (cps[i + 1] == 'x' || cps[i + 1] == 'X')
                    && isNHexAt(cps, i + 2, 2)) {
                int cp = parseHexInt(cps, i + 2, 2);
                outCps.add(cp);
                outStarts.add(inStarts[i]);
                outEnds.add(inEnds[i + 3]);
                changed = true;
                i += 4;
                handled = true;
            }

            // 5. JSON escaped slash \/, quotes \" / \', and control escapes
            // A deeper-level decoded literal backslash (origLen > nextOrigLen) never escapes a shallower quote.
            if (!handled && ch == '\\' && i + 1 < len) {
                int nxt = cps[i + 1];
                boolean isEscapedQuote = (nxt == '"' || nxt == '\'')
                        && (inEnds[i] - inStarts[i]) <= (inEnds[i + 1] - inStarts[i + 1]);
                if (nxt == '/' || isEscapedQuote) {
                    outCps.add(nxt);
                    outStarts.add(inStarts[i]);
                    outEnds.add(inEnds[i + 1]);
                    changed = true;
                    i += 2;
                    handled = true;
                } else {
                    int mapped = jsonControlEscapeValue(nxt);
                    if (mapped >= 0) {
                        outCps.add(mapped);
                        outStarts.add(inStarts[i]);
                        outEnds.add(inEnds[i + 1]);
                        changed = true;
                        i += 2;
                        handled = true;
                    }
                }
            }

            // 6. Percent-encoding %XX (single ASCII byte or contiguous non-ASCII UTF-8 run)
            if (!handled && ch == '%' && isValidPercentAt(cps, i)) {
                int byteVal = (hexValue(cps[i + 1]) << 4) | hexValue(cps[i + 2]);
                if (byteVal < 0x80) {
                    outCps.add(byteVal);
                    outStarts.add(inStarts[i]);
                    outEnds.add(inEnds[i + 2]);
                    changed = true;
                    i += 3;
                } else {
                    int runStart = i;
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    while (i < len && isValidPercentAt(cps, i)) {
                        int b = (hexValue(cps[i + 1]) << 4) | hexValue(cps[i + 2]);
                        if (b < 0x80) {
                            break;
                        }
                        baos.write(b);
                        i += 3;
                    }
                    String decoded = decodeUtf8Replacing(baos.toByteArray());
                    int spanS = inStarts[runStart];
                    int spanE = inEnds[i - 1];
                    int j = 0;
                    while (j < decoded.length()) {
                        int decCp = decoded.codePointAt(j);
                        outCps.add(decCp);
                        outStarts.add(spanS);
                        outEnds.add(spanE);
                        j += Character.charCount(decCp);
                    }
                    changed = true;
                }
                handled = true;
            }

            if (!handled) {
                outCps.add(ch);
                outStarts.add(inStarts[i]);
                outEnds.add(inEnds[i]);
                i++;
            }
        }

        return new MappedDecodeResult(new MappedView(outCps.toArray(), outStarts.toArray(), outEnds.toArray()), changed);
    }

    // -------------------------------------------------------------------------
    // O(N) KMP explicit secret expansion & matching (\r / \r\n + control-scrubbed)
    // -------------------------------------------------------------------------

    private static List<KmpPattern> expandExplicitSecrets(Collection<String> secrets) {
        if (secrets == null || secrets.isEmpty()) {
            return List.of();
        }
        Set<String> variants = new LinkedHashSet<>();
        for (String raw : secrets) {
            if (raw == null || raw.isEmpty()) {
                continue;
            }
            expandOneExplicit(variants, raw);
            String trimmed = raw.trim();
            if (!trimmed.equals(raw)) {
                expandOneExplicit(variants, trimmed);
            }
            // \r / \r\n normalization variants
            if (raw.indexOf('\r') >= 0 || raw.indexOf('\n') >= 0) {
                String lf = raw.replace("\r\n", "\n").replace('\r', '\n');
                if (!lf.equals(raw)) {
                    expandOneExplicit(variants, lf);
                    String lfTrim = lf.trim();
                    if (!lfTrim.equals(lf)) {
                        expandOneExplicit(variants, lfTrim);
                    }
                }
                String crlf = lf.replace("\n", "\r\n");
                if (!crlf.equals(raw) && !crlf.equals(lf)) {
                    expandOneExplicit(variants, crlf);
                }
                String cr = lf.replace('\n', '\r');
                if (!cr.equals(raw) && !cr.equals(lf)) {
                    expandOneExplicit(variants, cr);
                }
                String scrubbedLf = scrubControlChars(lf);
                if (!scrubbedLf.equals(lf)) {
                    expandOneExplicit(variants, scrubbedLf);
                    String scrubbedLfTrim = scrubbedLf.trim();
                    if (!scrubbedLfTrim.equals(scrubbedLf)) {
                        expandOneExplicit(variants, scrubbedLfTrim);
                    }
                }
            }
            // Control-scrubbed variant
            String scrubbed = scrubControlChars(raw);
            if (!scrubbed.equals(raw)) {
                expandOneExplicit(variants, scrubbed);
                String scrubbedTrimmed = scrubbed.trim();
                if (!scrubbedTrimmed.equals(scrubbed)) {
                    expandOneExplicit(variants, scrubbedTrimmed);
                }
            }
        }
        if (variants.isEmpty()) {
            return List.of();
        }
        List<String> sorted = new ArrayList<>(variants);
        sorted.sort(Comparator.comparingInt(String::length).reversed());
        List<KmpPattern> patterns = new ArrayList<>(sorted.size());
        for (String s : sorted) {
            int[] needle = toInitialMappedView(s).cps();
            if (needle.length > 0) {
                patterns.add(new KmpPattern(needle, buildKmpTable(needle)));
            }
        }
        return patterns;
    }

    private static void expandOneExplicit(Set<String> variants, String base) {
        if (!isSafeExplicitSecretVariant(base)) {
            return;
        }
        addVariant(variants, base);
        String jsonEsc = jsonEscapeContent(base);
        addVariant(variants, jsonEsc);
        if (jsonEsc.indexOf('/') >= 0) {
            addVariant(variants, jsonEsc.replace("/", "\\/"));
        }
        if (base.indexOf('/') >= 0) {
            addVariant(variants, base.replace("/", "\\/"));
        }
        if (!containsUnpairedSurrogate(base)) {
            byte[] utf8 = base.getBytes(StandardCharsets.UTF_8);
            String pctUpper = rfc3986EncodeBytes(utf8, true);
            String pctLower = rfc3986EncodeBytes(utf8, false);
            addVariant(variants, pctUpper);
            addVariant(variants, pctLower);
            addVariant(variants, rfc3986EncodeBytes(pctUpper.getBytes(StandardCharsets.US_ASCII), true));
        }
    }

    private static void addVariant(Set<String> variants, String candidate) {
        if (isSafeExplicitSecretVariant(candidate)) {
            variants.add(candidate);
        }
    }

    private static boolean isSafeExplicitSecretVariant(String candidate) {
        return candidate != null
                && candidate.length() >= MIN_EXPLICIT_SECRET_LENGTH
                && !candidate.isBlank()
                && !REDACTED_UPPER.contains(candidate.toUpperCase(Locale.ROOT));
    }

    private static int[] buildKmpTable(int[] needle) {
        int[] lps = new int[needle.length];
        int length = 0;
        int i = 1;
        while (i < needle.length) {
            if (needle[i] == needle[length]) {
                length++;
                lps[i] = length;
                i++;
            } else if (length != 0) {
                length = lps[length - 1];
            } else {
                lps[i] = 0;
                i++;
            }
        }
        return lps;
    }

    private static void collectExplicitSecretSpans(
            MappedView view,
            List<KmpPattern> patterns,
            List<Span> outSpans
    ) {
        if (patterns.isEmpty()) {
            return;
        }
        int[] cps = view.cps();
        int[] os = view.origStarts();
        int[] oe = view.origEnds();
        int hLen = cps.length;
        for (KmpPattern pat : patterns) {
            int[] needle = pat.cps();
            int[] lps = pat.lps();
            int nLen = needle.length;
            if (nLen == 0 || nLen > hLen) {
                continue;
            }
            int i = 0;
            int j = 0;
            while (i < hLen) {
                if (cps[i] == needle[j]) {
                    i++;
                    j++;
                    if (j == nLen) {
                        int matchStart = i - nLen;
                        outSpans.add(new Span(os[matchStart], oe[i - 1]));
                        // Non-overlapping jump to end of match keeps O(N) scan clean.
                        j = 0;
                    }
                } else if (j != 0) {
                    j = lps[j - 1];
                } else {
                    i++;
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // O(N) QuoteParityTracker + RFC 9110 Challenge Param Preservation
    // -------------------------------------------------------------------------

    private static final class QuoteParityTracker {
        private final Map<Long, Integer> parityMap = new HashMap<>();
        private int innerDoubleParity = 0;
        private int cursor = 0;

        private static long parityKey(int q, int exactRawLen) {
            long kind = q == '"' ? 0L : 1L;
            return (kind << 32) | (exactRawLen & 0xffffffffL);
        }

        private void resetLine() {
            parityMap.clear();
            innerDoubleParity = 0;
        }

        private int getParity(int q, int exactRawLen) {
            return parityMap.getOrDefault(parityKey(q, exactRawLen), 0);
        }

        private void toggle(int q, int exactRawLen) {
            long key = parityKey(q, exactRawLen);
            int next = parityMap.getOrDefault(key, 0) ^ 1;
            if (next == 0) {
                parityMap.remove(key);
                if (q == '\'' && exactRawLen == 1) {
                    innerDoubleParity = 0;
                }
            } else {
                parityMap.put(key, 1);
            }
        }

        private void toggleUnescapedQuote(int q, int exactRawLen) {
            if (q == '\'' && exactRawLen == 1 && getParity('"', 1) != 0) {
                // Ignore literal apostrophes / single quotes inside an active outer "..." span.
                return;
            }
            if (q == '"' && exactRawLen == 1 && getParity('\'', 1) != 0) {
                // Track double quotes inside an active outer '...' span separately; resets when '...' closes.
                innerDoubleParity ^= 1;
                return;
            }
            toggle(q, exactRawLen);
        }

        boolean isOdd(int q, int exactRawLen) {
            if (q != '"' && q != '\'') {
                return false;
            }
            if (q == '"' && exactRawLen == 1) {
                return getParity('"', 1) != 0 || innerDoubleParity != 0;
            }
            return getParity(q, exactRawLen) != 0;
        }

        void advanceTo(MappedView view, int target) {
            int[] cps = view.cps();
            int[] os = view.origStarts();
            int[] oe = view.origEnds();
            int len = cps.length;
            int limit = Math.min(target, len);

            while (cursor < limit) {
                int ch = cps[cursor];
                // Raw single-unit newline ONLY (never decoded \n escapes where oe - os > 1)
                if ((ch == '\r' || ch == '\n') && (oe[cursor] - os[cursor]) == 1) {
                    resetLine();
                    cursor++;
                } else if (ch == '\\') {
                    int bs = 0;
                    while (cursor + bs < limit && cps[cursor + bs] == '\\') {
                        bs++;
                    }
                    if (cursor + bs < limit && (cps[cursor + bs] == '"' || cps[cursor + bs] == '\'')) {
                        int qIdx = cursor + bs;
                        int q = cps[qIdx];
                        int quoteOnlyLen = oe[qIdx] - os[qIdx];
                        if ((bs & 1) == 0) {
                            // Even backslash run: literal backslashes followed by an unescaped quote.
                            toggleUnescapedQuote(q, quoteOnlyLen);
                        } else {
                            int lastBsLen = oe[qIdx - 1] - os[qIdx - 1];
                            int singleEscLen = oe[qIdx] - os[qIdx - 1];
                            int fullRunLen = oe[qIdx] - os[cursor];
                            if (lastBsLen > quoteOnlyLen) {
                                // Decoded literal backslash (deeper origLen) immediately before a shallower quote.
                                toggleUnescapedQuote(q, quoteOnlyLen);
                            } else if (bs == 1) {
                                toggle(q, singleEscLen);
                            } else if (isOdd(q, singleEscLen)) {
                                // Odd run >= 3 closing an already-open single-escaped quote (e.g. path=\"C:\\\\\").
                                toggle(q, singleEscLen);
                            } else {
                                toggle(q, fullRunLen);
                            }
                        }
                        cursor = qIdx + 1;
                    } else {
                        cursor += bs;
                    }
                } else {
                    if (ch == '"' || ch == '\'') {
                        int rawLen = oe[cursor] - os[cursor];
                        if (ch == '\'' && rawLen == 1 && getParity('"', 1) != 0) {
                            // Ignore literal apostrophes / single quotes inside an active outer "..." span.
                            cursor++;
                            continue;
                        }
                        boolean isContraction = ch == '\'' && rawLen == 1 && isEnglishContractionAt(cps, cursor);
                        boolean isPluralPossessive = ch == '\'' && rawLen == 1
                                && !isOdd(ch, rawLen)
                                && cursor >= 2
                                && (cps[cursor - 1] == 's' || cps[cursor - 1] == 'S')
                                && isAsciiAlpha(cps[cursor - 2])
                                && (cursor + 1 >= len || !isAsciiAlnum(cps[cursor + 1]));
                        if (!isContraction && !isPluralPossessive) {
                            toggleUnescapedQuote(ch, rawLen);
                        }
                    }
                    cursor++;
                }
            }
        }
    }

    private static boolean isEnglishContractionAt(int[] cps, int cursor) {
        int len = cps.length;
        if (cursor < 1 || cursor + 1 >= len) {
            return false;
        }
        int s0 = toLowerAscii(cps[cursor + 1]);
        int suffixLen = 0;
        boolean validForStandaloneI = false;
        if (s0 == 's' || s0 == 't' || s0 == 'm' || s0 == 'd') {
            if (cursor + 2 >= len || !isAsciiAlnum(cps[cursor + 2])) {
                suffixLen = 1;
                validForStandaloneI = (s0 == 'm' || s0 == 'd');
            }
        }
        if (suffixLen == 0 && cursor + 2 < len) {
            int s1 = toLowerAscii(cps[cursor + 2]);
            if (((s0 == 'l' && s1 == 'l') || (s0 == 'r' && s1 == 'e') || (s0 == 'v' && s1 == 'e'))
                    && (cursor + 3 >= len || !isAsciiAlnum(cps[cursor + 3]))) {
                suffixLen = 2;
                validForStandaloneI = (s0 == 'l' || s0 == 'v');
            }
        }
        if (suffixLen == 0) {
            return false;
        }
        if (cursor >= 2 && isAsciiAlpha(cps[cursor - 2]) && isAsciiAlpha(cps[cursor - 1])) {
            return true;
        }
        return validForStandaloneI
                && toLowerAscii(cps[cursor - 1]) == 'i'
                && (cursor == 1 || (!isAsciiAlnum(cps[cursor - 2]) && cps[cursor - 2] != '_'));
    }

    private static int toLowerAscii(int cp) {
        return (cp >= 'A' && cp <= 'Z') ? (cp + 32) : cp;
    }

    private static boolean isChallengeStructuralClose(int cp) {
        return cp == '}' || cp == ']' || cp == ',' || cp == ':' || cp == ')' || cp == ';' || cp == '>';
    }

    private static boolean isChallengeAfterCloseOk(int[] cps, int afterClose, boolean escapedQuote) {
        if (afterClose >= cps.length) {
            return true;
        }
        int ch = cps[afterClose];
        if (isAsciiSpace(ch) || ch == ',' || ch == ';' || ch == '}' || ch == ']'
                || ch == ')' || ch == '>' || ch == '"' || ch == '\'') {
            return true;
        }
        return escapedQuote && ch == '\\';
    }

    private static int matchingChallengeQuoteAfterOpen(
            MappedView view,
            QuoteParityTracker parity,
            int schemeStart,
            int tokEnd
    ) {
        int[] cps = view.cps();
        int[] os = view.origStarts();
        int[] oe = view.origEnds();
        int len = cps.length;
        if (tokEnd >= len) {
            return -1;
        }
        int first = cps[tokEnd];

        // Case 1: direct quote at tokEnd
        if (first == '"' || first == '\'') {
            int q = first;
            int innerRawLen = oe[tokEnd] - os[tokEnd];
            // Defeat direct-prefix quoted strings such as b'Basic realm='x' or "Basic realm="x".
            if (innerRawLen == 1 && schemeStart > 0 && cps[schemeStart - 1] == q) {
                return -1;
            }
            // Fail closed if outer raw double-quote is unclosed before a raw single-quoted challenge.
            if (q == '\'' && innerRawLen == 1 && parity.isOdd('"', 1)) {
                return -1;
            }
            if (parity.isOdd(q, innerRawLen)) {
                return -1;
            }
            int valStart = tokEnd + 1;
            if (valStart >= len || isChallengeStructuralClose(cps[valStart])) {
                return -1;
            }
            int scanLimit = Math.min(len, valStart + MAX_CHALLENGE_PARAM_VALUE_LEN);
            int p = valStart;
            boolean hasNonWs = false;
            int firstNonWs = 0;
            int lastNonWs = 0;
            while (p < scanLimit) {
                int c = cps[p];
                if (c == '\r' || c == '\n' || c == 0) {
                    return -1;
                }
                if (c == '\\') {
                    if (p + 1 >= scanLimit) {
                        return -1;
                    }
                    int escCh = cps[p + 1];
                    if (escCh == '\r' || escCh == '\n' || escCh == 0) {
                        return -1;
                    }
                    if (escCh == q && innerRawLen >= 2
                            && (oe[p] - os[p]) > 1
                            && (oe[p + 1] - os[p + 1]) == innerRawLen) {
                        hasNonWs = true;
                        if (firstNonWs == 0) {
                            firstNonWs = '\\';
                        }
                        lastNonWs = '\\';
                        p += 1;
                    } else {
                        hasNonWs = true;
                        if (firstNonWs == 0) {
                            firstNonWs = '\\';
                        }
                        lastNonWs = isAsciiSpace(escCh) ? '\\' : escCh;
                        p += 2;
                    }
                } else if (c == q) {
                    int closeRawLen = oe[p] - os[p];
                    boolean sameLevelClose = closeRawLen == innerRawLen
                            || (innerRawLen >= 2 && closeRawLen > innerRawLen && ((closeRawLen - innerRawLen) & 1) == 0);
                    if (sameLevelClose) {
                        if (!hasNonWs || isChallengeStructuralClose(firstNonWs) || lastNonWs == '=') {
                            return -1;
                        }
                        if (!isChallengeAfterCloseOk(cps, p + 1, innerRawLen >= 2)) {
                            return -1;
                        }
                        return valStart;
                    }
                    return -1;
                } else {
                    if (!isAsciiSpace(c)) {
                        hasNonWs = true;
                        if (firstNonWs == 0) {
                            firstNonWs = c;
                        }
                        lastNonWs = c;
                    }
                    p++;
                }
            }
            return -1;
        }

        // Case 2: backslash-escaped quote at tokEnd (e.g. \"Paymos\" or \\\"Paymos\\\" in JSON logs)
        if (first == '\\') {
            int bs = 0;
            while (tokEnd + bs < len && cps[tokEnd + bs] == '\\') {
                bs++;
            }
            if ((bs & 1) == 0 || tokEnd + bs >= len) {
                return -1;
            }
            int qIdx = tokEnd + bs;
            int q = cps[qIdx];
            if (q != '"' && q != '\'') {
                return -1;
            }
            int singleEscRawLen = oe[qIdx] - os[qIdx - 1];
            int fullOpenRawLen = oe[qIdx] - os[tokEnd];
            int parityRawLen = bs == 1 ? singleEscRawLen : fullOpenRawLen;
            if (parity.isOdd(q, parityRawLen)) {
                return -1;
            }
            int valStart = qIdx + 1;
            if (valStart >= len || isChallengeStructuralClose(cps[valStart])) {
                return -1;
            }
            int scanLimit = Math.min(len, valStart + MAX_CHALLENGE_PARAM_VALUE_LEN);
            int p = valStart;
            boolean hasNonWs = false;
            int firstNonWs = 0;
            int lastNonWs = 0;
            while (p < scanLimit) {
                int c = cps[p];
                if (c == '\r' || c == '\n' || c == 0 || c == q) {
                    return -1;
                }
                if (c == '\\') {
                    int cBs = 0;
                    while (p + cBs < len && cps[p + cBs] == '\\') {
                        cBs++;
                    }
                    if (p + cBs < len && cps[p + cBs] == q) {
                        if ((cBs & 1) == 0) {
                            return -1;
                        }
                        int candSingleEscRawLen = oe[p + cBs] - os[p + cBs - 1];
                        int candFullRawLen = oe[p + cBs] - os[p];
                        int afterClose = p + cBs + 1;
                        if (bs == 1 && cBs >= 1 && candSingleEscRawLen == singleEscRawLen) {
                            if (cBs > 1) {
                                hasNonWs = true;
                                if (firstNonWs == 0) {
                                    firstNonWs = '\\';
                                }
                                lastNonWs = '\\';
                            }
                            if (!hasNonWs || isChallengeStructuralClose(firstNonWs) || lastNonWs == '=') {
                                return -1;
                            }
                            if (!isChallengeAfterCloseOk(cps, afterClose, true)) {
                                return -1;
                            }
                            return valStart;
                        }
                        if (cBs == bs && candFullRawLen == fullOpenRawLen) {
                            if (!hasNonWs || isChallengeStructuralClose(firstNonWs) || lastNonWs == '=') {
                                return -1;
                            }
                            if (!isChallengeAfterCloseOk(cps, afterClose, true)) {
                                return -1;
                            }
                            return valStart;
                        }
                        if (cBs < bs) {
                            return -1;
                        }
                        hasNonWs = true;
                        if (firstNonWs == 0) {
                            firstNonWs = '\\';
                        }
                        lastNonWs = q;
                        p += cBs + 1;
                    } else {
                        hasNonWs = true;
                        if (firstNonWs == 0) {
                            firstNonWs = '\\';
                        }
                        if ((cBs & 1) == 1 && p + cBs < len) {
                            int escCh = cps[p + cBs];
                            if (escCh == '\r' || escCh == '\n' || escCh == 0) {
                                return -1;
                            }
                            lastNonWs = isAsciiSpace(escCh) ? '\\' : escCh;
                            p += cBs + 1;
                        } else {
                            lastNonWs = '\\';
                            p += cBs;
                        }
                    }
                } else {
                    if (!isAsciiSpace(c)) {
                        hasNonWs = true;
                        if (firstNonWs == 0) {
                            firstNonWs = c;
                        }
                        lastNonWs = c;
                    }
                    p++;
                }
            }
            return -1;
        }
        return -1;
    }

    private static boolean isChallengeParamName(int[] cps, int start, int end) {
        int n = end - start;
        if (n <= 0 || n > MAX_CHALLENGE_PARAM_LEN) {
            return false;
        }
        StringBuilder sb = new StringBuilder(n);
        for (int k = start; k < end; k++) {
            int c = cps[k];
            if (c >= 'A' && c <= 'Z') {
                sb.append((char) (c + 32));
            } else if ((c >= 'a' && c <= 'z') || c == '_') {
                sb.append((char) c);
            } else {
                return false;
            }
        }
        return CHALLENGE_PARAM_NAMES.contains(sb.toString());
    }

    // -------------------------------------------------------------------------
    // O(N) Auth-scheme scanner (HMAC-SHA256, Bearer, Basic, Token)
    // -------------------------------------------------------------------------

    private static AuthSchemeMatch matchAuthSchemeAt(int[] cps, int offset) {
        int c0 = cps[offset];
        if (c0 == 'b' || c0 == 'B') {
            if (startsWithAsciiCiCps(cps, offset, "bearer")) {
                return new AuthSchemeMatch(AuthSchemeKind.BEARER, 6);
            }
            if (startsWithAsciiCiCps(cps, offset, "basic")) {
                return new AuthSchemeMatch(AuthSchemeKind.BASIC, 5);
            }
            return null;
        }
        if (c0 == 't' || c0 == 'T') {
            return startsWithAsciiCiCps(cps, offset, "token")
                    ? new AuthSchemeMatch(AuthSchemeKind.TOKEN, 5)
                    : null;
        }
        if (c0 == 'h' || c0 == 'H') {
            return startsWithAsciiCiCps(cps, offset, "hmac-sha256")
                    ? new AuthSchemeMatch(AuthSchemeKind.HMAC, 11)
                    : null;
        }
        return null;
    }

    private static boolean isAdjacentAuthScheme(int[] cps, int pos) {
        AuthSchemeMatch matched = matchAuthSchemeAt(cps, pos);
        if (matched == null) {
            return false;
        }
        int after = pos + matched.length();
        if (after >= cps.length) {
            return true;
        }
        int ch = cps[after];
        return isAuthSeparator(ch) || ch == ':' || !isAuthTokenChar(ch);
    }

    private static void collectAuthSchemeSpans(MappedView view, List<Span> outSpans) {
        int[] cps = view.cps();
        int[] os = view.origStarts();
        int[] oe = view.origEnds();
        int len = cps.length;
        int i = 0;

        QuoteParityTracker quoteParity = new QuoteParityTracker();

        // Watermark cache over maximal contiguous unquoted token runs guarantees strict O(N).
        boolean hasCachedRun = false;
        int cachedRunStart = 0;
        int cachedRunEnd = 0;
        int cachedCoreEnd = 0;
        boolean cachedBasicScanned = false;
        boolean cachedBasicHasBad = false;
        int cachedBasicLastBad = 0;
        int cachedBasicCheckedFrom = 0;

        while (i < len) {
            if (i > 0 && os[i] == oe[i - 1] && (isAsciiAlnum(cps[i - 1]) || cps[i - 1] == '_')) {
                i++;
                continue;
            }
            AuthSchemeMatch matched = matchAuthSchemeAt(cps, i);
            if (matched == null) {
                i++;
                continue;
            }
            int wsStart = i + matched.length();
            int wsEnd = wsStart;
            while (wsEnd < len && isAuthSeparator(cps[wsEnd])) {
                wsEnd++;
            }
            if (wsEnd < len && cps[wsEnd] == ':') {
                wsEnd++;
                while (wsEnd < len && isAuthSeparator(cps[wsEnd])) {
                    wsEnd++;
                }
            }
            if (wsEnd == wsStart || wsEnd >= len) {
                i = Math.max(wsEnd, i + 1);
                continue;
            }

            int quoteChar = 0;
            int tokStart = wsEnd;
            if (cps[tokStart] == '"' || cps[tokStart] == '\'') {
                quoteChar = cps[tokStart];
                tokStart++;
            }
            if (tokStart >= len) {
                i = wsEnd + 1;
                continue;
            }
            if (isAdjacentAuthScheme(cps, tokStart)) {
                i = tokStart;
                continue;
            }

            int tokEnd;
            int coreEnd;
            if (quoteChar == 0 && hasCachedRun && cachedRunStart <= tokStart && tokStart < cachedRunEnd) {
                tokEnd = cachedRunEnd;
                coreEnd = cachedCoreEnd;
            } else {
                tokEnd = tokStart;
                while (tokEnd < len) {
                    if (quoteChar != 0 && cps[tokEnd] == quoteChar) {
                        break;
                    }
                    if (startsWithRedactedCps(cps, tokEnd)) {
                        tokEnd += REDACTED.length();
                    } else if (isAuthTokenChar(cps[tokEnd])) {
                        tokEnd++;
                    } else if (cps[tokEnd] == '\\' && tokEnd + 1 < len && cps[tokEnd + 1] == '/') {
                        tokEnd += 2;
                    } else {
                        break;
                    }
                }
                coreEnd = tokEnd;
                boolean trailingDotBoundary = quoteChar != 0 || tokEnd == len || !isAuthTokenChar(cps[tokEnd]);
                if (trailingDotBoundary) {
                    while (coreEnd > tokStart && cps[coreEnd - 1] == '.') {
                        coreEnd--;
                    }
                }
                if (quoteChar == 0) {
                    hasCachedRun = true;
                    cachedRunStart = tokStart;
                    cachedRunEnd = tokEnd;
                    cachedCoreEnd = coreEnd;
                    cachedBasicScanned = false;
                    cachedBasicHasBad = false;
                    cachedBasicLastBad = 0;
                    cachedBasicCheckedFrom = coreEnd;
                }
            }

            boolean advanced = false;
            if (coreEnd > tokStart) {
                if (quoteChar == 0
                        && coreEnd > tokStart + 1
                        && (coreEnd - 1 - tokStart) <= MAX_CHALLENGE_PARAM_LEN
                        && cps[coreEnd - 1] == '='
                        && tokEnd < len
                        && (cps[tokEnd] == '"' || cps[tokEnd] == '\'' || cps[tokEnd] == '\\')
                        && isChallengeParamName(cps, tokStart, coreEnd - 1)) {
                    quoteParity.advanceTo(view, i);
                    int afterOpen = matchingChallengeQuoteAfterOpen(view, quoteParity, i, tokEnd);
                    if (afterOpen >= 0) {
                        i = afterOpen;
                        advanced = true;
                    }
                }

                if (!advanced) {
                    boolean shouldRedact = false;
                    switch (matched.kind()) {
                        case BASIC -> {
                            boolean rejectedBasic = false;
                            if (quoteChar == 0) {
                                if (!cachedBasicScanned) {
                                    cachedBasicScanned = true;
                                    cachedBasicHasBad = false;
                                    for (int idx = coreEnd - 1; idx >= tokStart; idx--) {
                                        if (!isBasicTokenChar(cps[idx])) {
                                            cachedBasicHasBad = true;
                                            cachedBasicLastBad = idx;
                                            break;
                                        }
                                    }
                                    cachedBasicCheckedFrom = cachedBasicHasBad ? cachedBasicLastBad : tokStart;
                                } else if (!cachedBasicHasBad && tokStart < cachedBasicCheckedFrom) {
                                    for (int idx = cachedBasicCheckedFrom - 1; idx >= tokStart; idx--) {
                                        if (!isBasicTokenChar(cps[idx])) {
                                            cachedBasicHasBad = true;
                                            cachedBasicLastBad = idx;
                                            break;
                                        }
                                    }
                                    cachedBasicCheckedFrom = tokStart;
                                }
                                if (cachedBasicHasBad && cachedBasicLastBad >= tokStart) {
                                    rejectedBasic = true;
                                }
                            }
                            if (!rejectedBasic) {
                                shouldRedact = looksLikeBasicToken(cps, tokStart, coreEnd);
                            }
                        }
                        case HMAC -> {
                            if (!isRedactedPlaceholderRange(cps, tokStart, coreEnd)
                                    && !isAuthProseWord(cps, tokStart, coreEnd)) {
                                boolean hasColon = false;
                                for (int k = tokStart; k < coreEnd; k++) {
                                    if (cps[k] == ':') {
                                        hasColon = true;
                                        break;
                                    }
                                }
                                shouldRedact = hasColon || (coreEnd - tokStart) >= 6;
                            }
                        }
                        case BEARER, TOKEN -> shouldRedact = looksLikeBearerToken(cps, tokStart, coreEnd);
                    }

                    if (shouldRedact) {
                        outSpans.add(new Span(os[tokStart], oe[coreEnd - 1]));
                        i = (quoteChar != 0 && tokEnd < len && cps[tokEnd] == quoteChar) ? tokEnd + 1 : tokEnd;
                        advanced = true;
                    }
                }
            }

            if (!advanced) {
                i = quoteChar != 0 ? tokStart : Math.max(wsEnd, i + 1);
            }
        }
    }

    private static boolean isRedactedPlaceholderRange(int[] cps, int start, int end) {
        int n = end - start;
        if (n == REDACTED.length()) {
            return startsWithRedactedCps(cps, start);
        }
        if (n == REDACTED.length() + 1) {
            return startsWithRedactedCps(cps, start) && cps[start + REDACTED.length()] == '.';
        }
        return false;
    }

    private static boolean isAuthProseWord(int[] cps, int start, int end) {
        int n = end - start;
        if (n <= 0 || n > 32) {
            return false;
        }
        boolean allLower = true;
        boolean allUpper = true;
        boolean isTitle = true;
        StringBuilder sb = new StringBuilder(n);
        for (int k = start; k < end; k++) {
            int c = cps[k];
            boolean lower = c >= 'a' && c <= 'z';
            boolean upper = c >= 'A' && c <= 'Z';
            if (!lower && !upper) {
                return false;
            }
            if (upper) {
                allLower = false;
                if (k > start) {
                    isTitle = false;
                }
                sb.append((char) (c + 32));
            } else {
                allUpper = false;
                if (k == start) {
                    isTitle = false;
                }
                sb.append((char) c);
            }
        }
        return (allLower || allUpper || isTitle) && AUTH_PROSE_STOPWORDS.contains(sb.toString());
    }

    private static boolean looksLikeBearerToken(int[] cps, int start, int end) {
        int n = end - start;
        if (n < 4 || isRedactedPlaceholderRange(cps, start, end) || isAuthProseWord(cps, start, end)) {
            return false;
        }
        if (n >= 6) {
            return true;
        }
        for (int k = start; k < end; k++) {
            int c = cps[k];
            if (!(c >= 'a' && c <= 'z')) {
                return true;
            }
        }
        return false;
    }

    private static boolean looksLikeBasicToken(int[] cps, int start, int end) {
        int n = end - start;
        if (n < 4 || isRedactedPlaceholderRange(cps, start, end) || isAuthProseWord(cps, start, end)) {
            return false;
        }
        boolean hasUpper = false;
        boolean hasLower = false;
        boolean hasSpecial = false;
        for (int k = start; k < end; k++) {
            int c = cps[k];
            if (c >= 'A' && c <= 'Z') {
                hasUpper = true;
            } else if (c >= 'a' && c <= 'z') {
                hasLower = true;
            } else if ((c >= '0' && c <= '9')
                    || c == '+' || c == '/' || c == '=' || c == ':' || c == '-' || c == '_') {
                hasSpecial = true;
            } else {
                return false;
            }
        }
        return n >= 8 || (hasUpper && hasLower) || hasSpecial;
    }

    // -------------------------------------------------------------------------
    // O(N) v1=<hex> webhook signature scanner
    // -------------------------------------------------------------------------

    private static void collectV1HexSpans(MappedView view, List<Span> outSpans) {
        int[] cps = view.cps();
        int[] os = view.origStarts();
        int[] oe = view.origEnds();
        int len = cps.length;
        if (len < 19) {
            return;
        }
        int i = 0;
        while (i <= len - 3) {
            int c0 = cps[i];
            if ((c0 != 'v' && c0 != 'V') || cps[i + 1] != '1') {
                i++;
                continue;
            }
            if (i > 0 && os[i] == oe[i - 1] && isAsciiAlnum(cps[i - 1])) {
                i += 2;
                continue;
            }
            int p = i + 2;
            if (i > 0 && (cps[i - 1] == '"' || cps[i - 1] == '\'') && p < len && cps[p] == cps[i - 1]) {
                p++;
            }
            while (p < len && isAsciiSpace(cps[p])) {
                p++;
            }
            if (p >= len || (cps[p] != '=' && cps[p] != ':')) {
                i += 2;
                continue;
            }
            p++;
            while (p < len && isAsciiSpace(cps[p])) {
                p++;
            }
            int quoteChar = 0;
            if (p < len && (cps[p] == '"' || cps[p] == '\'')) {
                quoteChar = cps[p];
                p++;
            }
            int hexStart = p;
            while (p < len && isHexCode(cps[p])) {
                p++;
            }
            int hexLen = p - hexStart;
            boolean rightOk = p == len || (quoteChar != 0 && cps[p] == quoteChar) || !isAsciiAlnum(cps[p]);
            if (hexLen >= 64 || (hexLen >= 16 && rightOk)) {
                outSpans.add(new Span(os[hexStart], oe[p - 1]));
                i = (quoteChar != 0 && p < len && cps[p] == quoteChar) ? p + 1 : p;
            } else {
                i = quoteChar != 0 ? hexStart : Math.max(p, i + 2);
            }
        }
    }

    // -------------------------------------------------------------------------
    // O(N) Paymos credential prefix scanner
    // -------------------------------------------------------------------------

    private static int matchCredentialPrefixAt(int[] cps, int offset) {
        int c0 = cps[offset];
        if (c0 == 'p' || c0 == 'P') {
            if (startsWithAsciiCiCps(cps, offset, "pk_live_") || startsWithAsciiCiCps(cps, offset, "pk_test_")) {
                return 8;
            }
            return 0;
        }
        if (c0 == 'r' || c0 == 'R') {
            if (startsWithAsciiCiCps(cps, offset, "rk_live_")
                    || startsWithAsciiCiCps(cps, offset, "rk_test_")
                    || startsWithAsciiCiCps(cps, offset, "rs_live_")
                    || startsWithAsciiCiCps(cps, offset, "rs_test_")) {
                return 8;
            }
            return 0;
        }
        if (c0 == 's' || c0 == 'S') {
            if (startsWithAsciiCiCps(cps, offset, "sk_live_") || startsWithAsciiCiCps(cps, offset, "sk_test_")) {
                return 8;
            }
            return 0;
        }
        if (c0 == 'w' || c0 == 'W') {
            if (startsWithAsciiCiCps(cps, offset, "whsec_")) {
                return 6;
            }
            if (startsWithAsciiCiCps(cps, offset, "wgt_")) {
                return 4;
            }
            return 0;
        }
        return 0;
    }

    private static void collectCredentialPrefixSpans(MappedView view, List<Span> outSpans) {
        int[] cps = view.cps();
        int[] os = view.origStarts();
        int[] oe = view.origEnds();
        int len = cps.length;
        if (len < 5) {
            return;
        }
        int i = 0;
        while (i < len) {
            // Stripped-span gap os[i] > oe[i - 1] breaks prefix-gluing without triggering false positives
            // on adjacent English words such as task_live_1, orders_live_1, inv_orders_live_1.
            if (i > 0 && os[i] == oe[i - 1] && isAsciiAlnum(cps[i - 1])) {
                i++;
                continue;
            }
            int prefixLen = matchCredentialPrefixAt(cps, i);
            if (prefixLen == 0) {
                i++;
                continue;
            }
            int bodyStart = i + prefixLen;
            int bodyEnd = bodyStart;
            while (bodyEnd < len) {
                int ch = cps[bodyEnd];
                if (ch == '%') {
                    if (isValidPercentAt(cps, bodyEnd)) {
                        int decodedByte = (hexValue(cps[bodyEnd + 1]) << 4) | hexValue(cps[bodyEnd + 2]);
                        if (decodedByte <= 0x20 || decodedByte == 0x7f
                                || (decodedByte < 0x80 && isCredentialDelimiter(decodedByte))) {
                            break;
                        }
                        bodyEnd += 3;
                    } else {
                        bodyEnd++;
                    }
                } else if (isCredentialBodyChar(ch)) {
                    bodyEnd++;
                } else if (ch == '\\' && bodyEnd + 1 < len && cps[bodyEnd + 1] == '/') {
                    bodyEnd += 2;
                } else {
                    break;
                }
            }

            int coreEnd = bodyEnd;
            if (bodyEnd > bodyStart && (bodyEnd == len || isAsciiSpace(cps[bodyEnd]))) {
                int trimmed = coreEnd;
                while (trimmed > bodyStart && cps[trimmed - 1] == '.') {
                    trimmed--;
                }
                if (trimmed > bodyStart) {
                    coreEnd = trimmed;
                }
            }

            if (coreEnd > bodyStart) {
                int starsStart = coreEnd;
                while (starsStart > bodyStart && cps[starsStart - 1] == '*') {
                    starsStart--;
                }
                if (starsStart > bodyStart) {
                    outSpans.add(new Span(os[i], oe[coreEnd - 1]));
                }
            }

            i = Math.max(bodyEnd, bodyStart);
        }
    }

    // -------------------------------------------------------------------------
    // Span aggregation, merging, and single-pass application
    // -------------------------------------------------------------------------

    private static List<Span> collectAllSpansAcrossViews(List<MappedView> views, List<KmpPattern> patterns) {
        List<Span> spans = new ArrayList<>();
        for (MappedView view : views) {
            collectExplicitSecretSpans(view, patterns, spans);
            collectAuthSchemeSpans(view, spans);
            collectV1HexSpans(view, spans);
            collectCredentialPrefixSpans(view, spans);
        }
        return spans;
    }

    private static String applySpans(String text, List<Span> rawSpans) {
        int textLen = text.length();
        List<Span> valid = new ArrayList<>(rawSpans.size());
        for (Span s : rawSpans) {
            if (s.start() >= 0 && s.start() < s.end() && s.end() <= textLen) {
                valid.add(s);
            }
        }
        if (valid.isEmpty()) {
            return text;
        }
        valid.sort(Comparator.comparingInt(Span::start).thenComparingInt(Span::end));
        List<Span> merged = new ArrayList<>(valid.size());
        merged.add(valid.get(0));
        for (int idx = 1; idx < valid.size(); idx++) {
            Span curr = valid.get(idx);
            Span last = merged.get(merged.size() - 1);
            if (curr.start() <= last.end()) {
                if (curr.end() > last.end()) {
                    merged.set(merged.size() - 1, new Span(last.start(), curr.end()));
                }
            } else {
                merged.add(curr);
            }
        }
        StringBuilder out = new StringBuilder(textLen);
        int cursor = 0;
        for (Span sp : merged) {
            if (sp.start() > cursor) {
                out.append(text, cursor, sp.start());
            }
            out.append(REDACTED);
            cursor = sp.end();
        }
        if (cursor < textLen) {
            out.append(text, cursor, textLen);
        }
        return out.toString();
    }

    // -------------------------------------------------------------------------
    // Low-level character helpers
    // -------------------------------------------------------------------------

    static boolean isPrintableAsciiOnly(String value) {
        int len = value.length();
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (c < 0x21 || c > 0x7e) {
                return false;
            }
        }
        return true;
    }

    static boolean startsWithAsciiCi(String text, int offset, String targetLower) {
        int tLen = targetLower.length();
        if (offset < 0 || offset + tLen > text.length()) {
            return false;
        }
        for (int k = 0; k < tLen; k++) {
            int c = text.charAt(offset + k);
            if (c >= 'A' && c <= 'Z') {
                c += 32;
            }
            if (c != targetLower.charAt(k)) {
                return false;
            }
        }
        return true;
    }

    private static boolean startsWithAsciiCiCps(int[] cps, int offset, String targetLower) {
        int tLen = targetLower.length();
        if (offset < 0 || offset + tLen > cps.length) {
            return false;
        }
        for (int k = 0; k < tLen; k++) {
            int c = cps[offset + k];
            if (c >= 'A' && c <= 'Z') {
                c += 32;
            }
            if (c != targetLower.charAt(k)) {
                return false;
            }
        }
        return true;
    }

    private static boolean startsWithRedactedCps(int[] cps, int offset) {
        int rLen = REDACTED.length();
        if (offset < 0 || offset + rLen > cps.length) {
            return false;
        }
        for (int k = 0; k < rLen; k++) {
            if (cps[offset + k] != REDACTED.charAt(k)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isDisallowedControlCode(int code) {
        return code <= 0x1f || (code >= 0x7f && code <= 0x9f) || code == 0x2028 || code == 0x2029;
    }

    private static boolean isStrippableControlCode(int code) {
        return (code >= 0x00 && code <= 0x08)
                || code == 0x0b || code == 0x0c
                || (code >= 0x0e && code <= 0x1f)
                || (code >= 0x7f && code <= 0x9f);
    }

    private static boolean isLoneSurrogateCode(int code) {
        return code >= 0xd800 && code <= 0xdfff;
    }

    private static boolean isHexCode(int code) {
        return (code >= '0' && code <= '9')
                || (code >= 'A' && code <= 'F')
                || (code >= 'a' && code <= 'f');
    }

    private static int hexValue(int code) {
        if (code >= '0' && code <= '9') {
            return code - '0';
        }
        if (code >= 'A' && code <= 'F') {
            return code - 'A' + 10;
        }
        if (code >= 'a' && code <= 'f') {
            return code - 'a' + 10;
        }
        return -1;
    }

    private static boolean isAsciiAlpha(int code) {
        return (code >= 'A' && code <= 'Z') || (code >= 'a' && code <= 'z');
    }

    private static boolean isAsciiAlnum(int code) {
        return (code >= '0' && code <= '9') || isAsciiAlpha(code);
    }

    private static boolean isAsciiSpace(int code) {
        return code == ' ' || code == '\t' || code == '\n' || code == '\r' || code == 0x0b || code == 0x0c;
    }

    private static boolean isAuthSeparator(int code) {
        return isAsciiSpace(code) || code == '+';
    }

    private static boolean isCredentialDelimiter(int code) {
        return switch (code) {
            case '"', '\'', '`', '<', '>', ',', ';', '(', ')', '[', ']', '{', '}', '\\', '&' -> true;
            default -> false;
        };
    }

    private static boolean isCredentialBodyChar(int code) {
        return code > 0x20 && code < 0x7f && !isCredentialDelimiter(code);
    }

    private static boolean isAuthTokenChar(int code) {
        return code > 0x20 && code < 0x7f && !isCredentialDelimiter(code);
    }

    private static boolean isBasicTokenChar(int code) {
        return isAsciiAlnum(code) || code == '+' || code == '/' || code == '='
                || code == ':' || code == '-' || code == '_';
    }

    private static String codePointsToString(int[] cps) {
        StringBuilder sb = new StringBuilder(cps.length);
        for (int cp : cps) {
            if (Character.isBmpCodePoint(cp)) {
                sb.append((char) cp);
            } else {
                sb.appendCodePoint(cp);
            }
        }
        return sb.toString();
    }

    private static String decodeUtf8Replacing(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPLACE)
                    .onUnmappableCharacter(CodingErrorAction.REPLACE)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException ex) {
            return "\ufffd";
        }
    }

    static String rfc3986EncodeBytes(byte[] bytes, boolean uppercaseHex) {
        StringBuilder out = new StringBuilder(bytes.length);
        for (byte raw : bytes) {
            int b = raw & 0xff;
            boolean unreserved = (b >= 'a' && b <= 'z')
                    || (b >= 'A' && b <= 'Z')
                    || (b >= '0' && b <= '9')
                    || b == '-' || b == '.' || b == '_' || b == '~';
            if (unreserved) {
                out.append((char) b);
            } else {
                out.append('%');
                char hi = Character.forDigit(b >>> 4, 16);
                char lo = Character.forDigit(b & 0x0f, 16);
                out.append(uppercaseHex ? Character.toUpperCase(hi) : hi);
                out.append(uppercaseHex ? Character.toUpperCase(lo) : lo);
            }
        }
        return out.toString();
    }

    private static String jsonEscapeContent(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }
}
