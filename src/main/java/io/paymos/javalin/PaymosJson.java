package io.paymos.javalin;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Zero-dependency strict RFC 8259 JSON parser and compact serializer with bounded nesting depth,
 * duplicate object key rejection, strict surrogate validation, and {@link BigDecimal} exponent
 * DoS protection ({@code |exp| <= 10_000} plus magnitude/scale guards before
 * {@link BigDecimal#longValueExact()}).
 */
public final class PaymosJson {

    /** Default maximum allowed JSON object/array nesting depth. */
    public static final int DEFAULT_MAX_DEPTH = 32;

    /** Maximum allowed absolute decimal exponent in JSON numbers (defends against BigDecimal DoS). */
    public static final int MAX_JSON_EXPONENT = 10_000;

    /** Maximum allowed character length of a single JSON number token (defends against O(N^2) BigDecimal DoS). */
    public static final int MAX_NUMBER_CHARS = 128;

    /** Maximum accepted JSON character input length (16 MiB). */
    public static final int MAX_INPUT_CHARS = 16 * 1024 * 1024;

    private PaymosJson() {
    }

    /** Exception thrown when JSON input violates strict RFC 8259 rules or safety bounds. */
    public static final class JsonException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public JsonException(String message) {
            super(message);
        }
    }

    /** Parses a strict RFC 8259 JSON object using default depth ({@value #DEFAULT_MAX_DEPTH}) and strict surrogate rejection. */
    public static Map<String, Object> parseObject(String json) {
        return parseObject(json, DEFAULT_MAX_DEPTH, true);
    }

    /** Parses a strict RFC 8259 JSON object with configurable depth and surrogate policy. */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String json, int maxDepth, boolean rejectLoneSurrogates) {
        Object parsed = parseValue(json, maxDepth, rejectLoneSurrogates);
        if (!(parsed instanceof Map<?, ?>)) {
            throw new JsonException("Expected a JSON object.");
        }
        return (Map<String, Object>) parsed;
    }

    /** Parses any strict RFC 8259 JSON value. */
    public static Object parseValue(String json, int maxDepth, boolean rejectLoneSurrogates) {
        if (json == null) {
            throw new JsonException("JSON input must not be null.");
        }
        if (json.length() > MAX_INPUT_CHARS) {
            throw new JsonException("JSON input exceeds maximum allowed size.");
        }
        if (maxDepth < 1) {
            throw new JsonException("maxDepth must be positive.");
        }
        if (rejectLoneSurrogates && PaymosRedactor.containsUnpairedSurrogate(json)) {
            throw new JsonException("JSON input must not contain unpaired UTF-16 surrogates.");
        }
        return new Parser(json, maxDepth, rejectLoneSurrogates).parseRoot();
    }

    /** Serializes a Map/Collection/String/Number/Boolean/null value to compact UTF-8 JSON. */
    public static String stringify(Object value) {
        StringBuilder out = new StringBuilder(128);
        writeValue(value, out, 0);
        return out.toString();
    }

    /** Extracts a String property if present and of type {@link String}. */
    public static Optional<String> getString(Map<String, Object> obj, String key) {
        if (obj == null || key == null) {
            return Optional.empty();
        }
        Object v = obj.get(key);
        return v instanceof String s ? Optional.of(s) : Optional.empty();
    }

    /**
     * Extracts an exact {@code long} property, guarding against {@link BigDecimal} scale/exponent
     * DoS before invoking {@link BigDecimal#longValueExact()}.
     */
    public static Optional<Long> getLong(Map<String, Object> obj, String key) {
        if (obj == null || key == null) {
            return Optional.empty();
        }
        return toExactLong(obj.get(key));
    }

    /** Converts a parsed JSON numeric value to an exact {@code long} with O(1) exponent/scale guards. */
    public static Optional<Long> toExactLong(Object value) {
        if (value instanceof Long l) {
            return Optional.of(l);
        }
        if (value instanceof Integer i) {
            return Optional.of(i.longValue());
        }
        if (value instanceof BigDecimal bd) {
            if (bd.signum() == 0) {
                return Optional.of(0L);
            }
            long mag = (long) bd.precision() - (long) bd.scale();
            if (mag < 1L || mag > 19L || (long) bd.scale() > (long) MAX_JSON_EXPONENT) {
                return Optional.empty();
            }
            try {
                return Optional.of(bd.longValueExact());
            } catch (ArithmeticException ex) {
                return Optional.empty();
            }
        }
        return Optional.empty();
    }

    /** Extracts a nested JSON object map if present. */
    @SuppressWarnings("unchecked")
    public static Optional<Map<String, Object>> getObject(Map<String, Object> obj, String key) {
        if (obj == null || key == null) {
            return Optional.empty();
        }
        Object v = obj.get(key);
        return v instanceof Map<?, ?> ? Optional.of((Map<String, Object>) v) : Optional.empty();
    }

    /** Extracts a nested JSON array list if present. */
    @SuppressWarnings("unchecked")
    public static Optional<List<Object>> getArray(Map<String, Object> obj, String key) {
        if (obj == null || key == null) {
            return Optional.empty();
        }
        Object v = obj.get(key);
        return v instanceof List<?> ? Optional.of((List<Object>) v) : Optional.empty();
    }

    private static void writeValue(Object value, StringBuilder out, int depth) {
        if (value == null) {
            out.append("null");
        } else if (value instanceof Boolean b) {
            out.append(b ? "true" : "false");
        } else if (value instanceof Number n) {
            if (n instanceof Double d && !Double.isFinite(d)) {
                throw new JsonException("Non-finite double cannot be serialized to JSON.");
            }
            if (n instanceof Float f && !Float.isFinite(f)) {
                throw new JsonException("Non-finite float cannot be serialized to JSON.");
            }
            out.append(n.toString());
        } else if (value instanceof String s) {
            writeString(s, out);
        } else if (value instanceof Map<?, ?> map) {
            if (depth >= DEFAULT_MAX_DEPTH) {
                throw new JsonException("JSON serialization depth limit exceeded.");
            }
            out.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!(entry.getKey() instanceof String key)) {
                    throw new JsonException("JSON object keys must be strings.");
                }
                if (!first) {
                    out.append(',');
                }
                first = false;
                writeString(key, out);
                out.append(':');
                writeValue(entry.getValue(), out, depth + 1);
            }
            out.append('}');
        } else if (value instanceof Collection<?> col) {
            if (depth >= DEFAULT_MAX_DEPTH) {
                throw new JsonException("JSON serialization depth limit exceeded.");
            }
            out.append('[');
            boolean first = true;
            for (Object item : col) {
                if (!first) {
                    out.append(',');
                }
                first = false;
                writeValue(item, out, depth + 1);
            }
            out.append(']');
        } else {
            throw new JsonException("Unsupported JSON value type.");
        }
    }

    private static void writeString(String s, StringBuilder out) {
        out.append('"');
        int len = s.length();
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 < len && Character.isLowSurrogate(s.charAt(i + 1))) {
                    out.append(c).append(s.charAt(++i));
                } else {
                    out.append('\uFFFD');
                }
                continue;
            }
            if (Character.isLowSurrogate(c)) {
                out.append('\uFFFD');
                continue;
            }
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
        out.append('"');
    }

    private static final class Parser {
        private final String src;
        private final int len;
        private final int maxDepth;
        private final boolean rejectLoneSurrogates;
        private int pos;

        Parser(String src, int maxDepth, boolean rejectLoneSurrogates) {
            this.src = src;
            this.len = src.length();
            this.maxDepth = maxDepth;
            this.rejectLoneSurrogates = rejectLoneSurrogates;
        }

        Object parseRoot() {
            skipWs();
            Object v = parseAny(0);
            skipWs();
            if (pos != len) {
                throw new JsonException("Unexpected trailing characters in JSON.");
            }
            return v;
        }

        private void skipWs() {
            while (pos < len) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        private Object parseAny(int depth) {
            if (pos >= len) {
                throw new JsonException("Unexpected end of JSON input.");
            }
            char c = src.charAt(pos);
            return switch (c) {
                case '{' -> parseObjectNode(depth + 1);
                case '[' -> parseArrayNode(depth + 1);
                case '"' -> parseStringNode();
                case 't' -> expectLiteral("true", Boolean.TRUE);
                case 'f' -> expectLiteral("false", Boolean.FALSE);
                case 'n' -> expectLiteral("null", null);
                default -> {
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        yield parseNumberNode();
                    }
                    throw new JsonException("Unexpected JSON token.");
                }
            };
        }

        private Map<String, Object> parseObjectNode(int depth) {
            if (depth > maxDepth) {
                throw new JsonException("JSON nesting depth exceeded.");
            }
            pos++; // '{'
            skipWs();
            Map<String, Object> map = new LinkedHashMap<>();
            Set<String> seenKeys = new HashSet<>();
            if (pos < len && src.charAt(pos) == '}') {
                pos++;
                return Collections.unmodifiableMap(map);
            }
            while (true) {
                skipWs();
                if (pos >= len || src.charAt(pos) != '"') {
                    throw new JsonException("Expected JSON object key string.");
                }
                String key = parseStringNode();
                if (!seenKeys.add(key)) {
                    throw new JsonException("Duplicate JSON object key.");
                }
                skipWs();
                if (pos >= len || src.charAt(pos) != ':') {
                    throw new JsonException("Expected ':' after JSON object key.");
                }
                pos++;
                skipWs();
                Object value = parseAny(depth);
                map.put(key, value);
                skipWs();
                if (pos >= len) {
                    throw new JsonException("Unterminated JSON object.");
                }
                char next = src.charAt(pos);
                if (next == ',') {
                    pos++;
                } else if (next == '}') {
                    pos++;
                    return Collections.unmodifiableMap(map);
                } else {
                    throw new JsonException("Expected ',' or '}' in JSON object.");
                }
            }
        }

        private List<Object> parseArrayNode(int depth) {
            if (depth > maxDepth) {
                throw new JsonException("JSON nesting depth exceeded.");
            }
            pos++; // '['
            skipWs();
            List<Object> list = new ArrayList<>();
            if (pos < len && src.charAt(pos) == ']') {
                pos++;
                return Collections.unmodifiableList(list);
            }
            while (true) {
                skipWs();
                list.add(parseAny(depth));
                skipWs();
                if (pos >= len) {
                    throw new JsonException("Unterminated JSON array.");
                }
                char next = src.charAt(pos);
                if (next == ',') {
                    pos++;
                } else if (next == ']') {
                    pos++;
                    return Collections.unmodifiableList(list);
                } else {
                    throw new JsonException("Expected ',' or ']' in JSON array.");
                }
            }
        }

        private String parseStringNode() {
            pos++; // '"'
            StringBuilder sb = new StringBuilder();
            while (pos < len) {
                char c = src.charAt(pos);
                if (c == '"') {
                    pos++;
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw new JsonException("Unescaped control character in JSON string.");
                }
                if (c == '\\') {
                    pos++;
                    if (pos >= len) {
                        throw new JsonException("Unterminated escape sequence in JSON string.");
                    }
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            char unit = readHex4();
                            if (Character.isHighSurrogate(unit)) {
                                if (pos + 5 < len && src.charAt(pos) == '\\' && src.charAt(pos + 1) == 'u') {
                                    int saved = pos;
                                    pos += 2;
                                    char low = readHex4();
                                    if (Character.isLowSurrogate(low)) {
                                        sb.append(unit).append(low);
                                    } else if (rejectLoneSurrogates) {
                                        throw new JsonException("Unpaired UTF-16 high surrogate in JSON string.");
                                    } else {
                                        pos = saved;
                                    }
                                } else if (rejectLoneSurrogates) {
                                    throw new JsonException("Unpaired UTF-16 high surrogate in JSON string.");
                                }
                            } else if (Character.isLowSurrogate(unit)) {
                                if (rejectLoneSurrogates) {
                                    throw new JsonException("Unpaired UTF-16 low surrogate in JSON string.");
                                }
                            } else {
                                sb.append(unit);
                            }
                        }
                        default -> throw new JsonException("Invalid escape character in JSON string.");
                    }
                } else if (Character.isHighSurrogate(c)) {
                    if (pos + 1 < len && Character.isLowSurrogate(src.charAt(pos + 1))) {
                        sb.append(c).append(src.charAt(pos + 1));
                        pos += 2;
                    } else if (rejectLoneSurrogates) {
                        throw new JsonException("Unpaired UTF-16 high surrogate in JSON string.");
                    } else {
                        pos++;
                    }
                } else if (Character.isLowSurrogate(c)) {
                    if (rejectLoneSurrogates) {
                        throw new JsonException("Unpaired UTF-16 low surrogate in JSON string.");
                    }
                    pos++;
                } else {
                    sb.append(c);
                    pos++;
                }
            }
            throw new JsonException("Unterminated JSON string.");
        }

        private char readHex4() {
            if (pos + 4 > len) {
                throw new JsonException("Incomplete \\uXXXX escape in JSON string.");
            }
            int val = 0;
            for (int k = 0; k < 4; k++) {
                char c = src.charAt(pos + k);
                int d;
                if (c >= '0' && c <= '9') {
                    d = c - '0';
                } else if (c >= 'a' && c <= 'f') {
                    d = c - 'a' + 10;
                } else if (c >= 'A' && c <= 'F') {
                    d = c - 'A' + 10;
                } else {
                    throw new JsonException("Invalid hex digit in \\uXXXX escape.");
                }
                val = (val << 4) | d;
            }
            pos += 4;
            return (char) val;
        }

        private Number parseNumberNode() {
            int start = pos;
            if (pos < len && src.charAt(pos) == '-') {
                pos++;
            }
            if (pos >= len) {
                throw new JsonException("Invalid JSON number.");
            }
            char first = src.charAt(pos);
            if (first == '0') {
                pos++;
                if (pos < len && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    throw new JsonException("Leading zeros are not allowed in JSON numbers.");
                }
            } else if (first >= '1' && first <= '9') {
                while (pos < len && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    pos++;
                    if (pos - start > MAX_NUMBER_CHARS) {
                        throw new JsonException(
                                "JSON number exceeds maximum allowed length (" + MAX_NUMBER_CHARS + " chars).");
                    }
                }
            } else {
                throw new JsonException("Invalid JSON number.");
            }

            boolean isFloat = false;
            if (pos < len && src.charAt(pos) == '.') {
                isFloat = true;
                pos++;
                if (pos >= len || src.charAt(pos) < '0' || src.charAt(pos) > '9') {
                    throw new JsonException("Invalid fractional JSON number.");
                }
                while (pos < len && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    pos++;
                    if (pos - start > MAX_NUMBER_CHARS) {
                        throw new JsonException(
                                "JSON number exceeds maximum allowed length (" + MAX_NUMBER_CHARS + " chars).");
                    }
                }
            }

            if (pos < len && (src.charAt(pos) == 'e' || src.charAt(pos) == 'E')) {
                isFloat = true;
                pos++;
                if (pos < len && (src.charAt(pos) == '+' || src.charAt(pos) == '-')) {
                    pos++;
                }
                if (pos >= len || src.charAt(pos) < '0' || src.charAt(pos) > '9') {
                    throw new JsonException("Invalid exponent in JSON number.");
                }
                long expAbs = 0L;
                while (pos < len && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                    int d = src.charAt(pos) - '0';
                    if (expAbs <= (long) MAX_JSON_EXPONENT) {
                        expAbs = expAbs * 10L + d;
                    }
                    pos++;
                    if (pos - start > MAX_NUMBER_CHARS) {
                        throw new JsonException(
                                "JSON number exceeds maximum allowed length (" + MAX_NUMBER_CHARS + " chars).");
                    }
                }
                if (expAbs > (long) MAX_JSON_EXPONENT) {
                    throw new JsonException(
                            "JSON number exponent out of supported range (-"
                                    + MAX_JSON_EXPONENT + ".." + MAX_JSON_EXPONENT + ").");
                }
            }

            if (pos - start > MAX_NUMBER_CHARS) {
                throw new JsonException(
                        "JSON number exceeds maximum allowed length (" + MAX_NUMBER_CHARS + " chars).");
            }
            String raw = src.substring(start, pos);
            if (!isFloat) {
                try {
                    return Long.parseLong(raw);
                } catch (NumberFormatException ignored) {
                    try {
                        return new BigDecimal(raw);
                    } catch (NumberFormatException | ArithmeticException ex) {
                        throw new JsonException("Invalid JSON integer number.");
                    }
                }
            }
            try {
                return new BigDecimal(raw);
            } catch (NumberFormatException | ArithmeticException ex) {
                throw new JsonException("Invalid JSON decimal number.");
            }
        }

        private Object expectLiteral(String lit, Object value) {
            if (pos + lit.length() <= len && src.regionMatches(pos, lit, 0, lit.length())) {
                pos += lit.length();
                return value;
            }
            throw new JsonException("Expected JSON literal '" + lit + "'.");
        }
    }
}
