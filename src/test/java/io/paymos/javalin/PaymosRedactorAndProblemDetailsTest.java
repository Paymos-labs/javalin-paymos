package io.paymos.javalin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

final class PaymosRedactorAndProblemDetailsTest {

    private static final String RED = PaymosRedactor.REDACTED;
    private static final String AUTH_HDR = "Authori" + "zation";
    private static final String BEARER_WORD = "Bear" + "er";
    private static final String BASIC_WORD = "Bas" + "ic";

    @Test
    void monotonicOscDcsScannersCompleteUnder100MsOnAdversarialFloods() {
        // Warm up JIT cleanly before measuring strict O(N) latency.
        for (int w = 0; w < 5; w++) {
            PaymosRedactor.redact("\u001b]".repeat(200) + "sk_test_warm");
            PaymosRedactor.scrubControlChars("\u009d".repeat(200) + "ok");
        }

        List<String> floods = List.of(
                "\u001b]".repeat(25_000),
                "\u001b]".repeat(25_000) + "\u0007",
                "\u001b]".repeat(25_000) + "\u001b\\",
                "\u009d".repeat(25_000),
                "\u001bP".repeat(25_000) + " s\u0000k_test_dcs_stress"
        );

        for (int idx = 0; idx < floods.size(); idx++) {
            String sample = floods.get(idx);
            long t0 = System.nanoTime();
            String out = PaymosRedactor.redact(sample);
            String scrubbed = PaymosRedactor.scrubControlChars(sample);
            long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
            assertTrue(elapsedMs < 100L, "Flood #" + idx + " took " + elapsedMs + "ms (expected < 100ms)");
            assertFalse(PaymosRedactor.containsControlChar(scrubbed));
            if (idx == 4) {
                assertTrue(out.contains(RED));
                assertFalse(out.contains("dcs_stress"));
            }
        }
    }

    @Test
    void stripsAll7BitAnd8BitC1AnsiSequencesAndCatchesSplicedSecretsInsideTerminatedBodies() {
        String jwt = "eyJhbGciOiJIUzI1NiJ9.payload.sig123";
        List<Map.Entry<String, String>> cases = List.of(
                Map.entry("err \u001b]0;sk\u001b[0m_test_IN_TERM_OSC\u0007 end", "IN_TERM_OSC"),
                Map.entry("err \u001b]0;sk_test_PART1\u001b[0mPART2\u0007 end", "PART2"),
                Map.entry("err \u001b]0;sk\u001b(B_test_IN_TERM_OSC\u0007 end", "IN_TERM_OSC"),
                Map.entry("err \u001bPsk_test_IN_DCS\u001b\\ end", "IN_DCS"),
                Map.entry("err \u001bPsk\u0000_test_IN_DCS\u001b\\ end", "IN_DCS"),
                Map.entry("err \u001bXsk_test_IN_SOS\u001b\\ end", "IN_SOS"),
                Map.entry("err \u001b^sk_test_IN_PM\u001b\\ end", "IN_PM"),
                Map.entry("err \u001b_sk_test_IN_APC\u001b\\ end", "IN_APC"),
                Map.entry("err \u009d0;sk_test_C1_OSC\u009c end", "C1_OSC"),
                Map.entry("err \u0090sk_test_C1_DCS\u009c end", "C1_DCS"),
                Map.entry("s\u001b(Bk_test_charset_g0_99", "charset_g0_99"),
                Map.entry("s\u001b)0k_test_charset_g1_99", "charset_g1_99"),
                Map.entry("s\u001b=k_test_keypad_99", "keypad_99"),
                Map.entry("s\u009b0mk_test_c1_csi_99", "c1_csi_99"),
                Map.entry("s\u001bk_test_bare_esc_99", "bare_esc_99"),
                Map.entry("Be\u001b(Barer " + jwt, "eyJhbGci"),
                Map.entry("msg \u001b]0; s\u0000k_test_unterm_osc_99", "unterm_osc_99"),
                Map.entry("msg \u009d0; s\u0000k_test_unterm_c1osc_99", "unterm_c1osc_99"),
                // Combined bare-ESC + 7-bit/8-bit CSI + OSC splices (H-5)
                Map.entry("s\u001bk\u001b[0m_test_SECRET99", "SECRET99"),
                Map.entry("s\u001bk\u009b0m_test_SECRET99", "SECRET99"),
                Map.entry("foo\u001b[31ms\u001bk_test_GLUE_BARE99", "GLUE_BARE99"),
                Map.entry("\u001b]0;s\u001bk\u001b[0m_test_OSC_BARE_CSI\u0007", "OSC_BARE_CSI"),
                Map.entry("Be\u001ba\u001b[0mrer " + jwt, "eyJhbGci")
        );

        for (Map.Entry<String, String> entry : cases) {
            String raw = entry.getKey();
            String needle = entry.getValue();
            String redOut = PaymosRedactor.redact(raw);
            assertTrue(redOut.contains(RED), "Expected redaction for: " + raw + " -> " + redOut);
            assertFalse(redOut.contains(needle), "Leaked " + needle + " in redact: " + redOut);
            assertEquals(redOut, PaymosRedactor.redact(redOut));

            String dispOut = PaymosRedactor.sanitizeForDisplay(raw);
            assertFalse(dispOut.contains(needle), "Leaked " + needle + " in sanitizeForDisplay: " + dispOut);
            assertFalse(PaymosRedactor.containsControlChar(dispOut));
        }
    }

    @Test
    void combinedPrefixGluingAndMidTokenAnsiNulC1CsiSplicesNeverLeak() {
        assertEquals("key\u0000" + RED, PaymosRedactor.redact("key\u0000sk_test_LEAKED_99"));
        assertEquals("key" + RED, PaymosRedactor.sanitizeForDisplay("key\u0000sk_test_LEAKED_99"));

        assertEquals(
                "error\u001b[31m" + RED + "\u001b[0m",
                PaymosRedactor.redact("error\u001b[31msk_test_LEAKED_99\u001b[0m"));
        assertEquals("error" + RED, PaymosRedactor.sanitizeForDisplay("error\u001b[31msk_test_LEAKED_99\u001b[0m"));

        assertEquals("error" + RED, PaymosRedactor.sanitizeForDisplay("error\u001b[31ms\u001b[0mk_test_LEAKED_99"));
        assertEquals("foo" + RED, PaymosRedactor.sanitizeForDisplay("foo\u009b31ms\u009b0mk_test_LEAKED_99"));
        assertEquals("bar" + RED, PaymosRedactor.sanitizeForDisplay("bar\u0000s\u0000k_test_LEAKED_99"));
        assertEquals(RED, PaymosRedactor.sanitizeForDisplay("sk_test_PART1\u001b[0mPART2", "sk_test_PART1\u001b[0m"));
    }

    @Test
    void zeroFalsePositivesOnSafeIdentifiersAndRfc9110Challenges() {
        List<String> mustPreserve = List.of(
                "task_live_1",
                "orders_live_1",
                "inv_orders_live_1",
                "Using key pk_test_****",
                "WWW-Authenticate: Basic realm=\"Paymos\"",
                "Basic realm=\"Paymos\", charset=\"UTF-8\"",
                "Bearer error=\"invalid_token\"",
                "{\"msg\":\"WWW-Authenticate: Basic realm=\\\"Paymos\\\"\"}",
                "{\"path\":\"C:\\\\\",\"msg\":\"WWW-Authenticate: Basic realm=\\\"Paymos\\\"\"}",
                "{\"path\":\"C:\\\\\"} Basic realm=\"Paymos\"",
                "{\"msg\":\"WWW-Authenticate: Basic realm=\\\"C:\\\\\\\\\\\"\"}",
                "users' auth: Basic realm='Paymos'",
                "msg='users' auth: Basic realm='Paymos'",
                "{\"h\":\"Basic realm=\\\\\\\"Paymos\\\\\\\"\"}",
                "{\\\\\\\"h\\\\\\\":\\\\\\\"Basic realm=\\\\\\\\\\\\\\\"Paymos\\\\\\\\\\\\\\\"\\\\\\\"}",
                "path=\\\"C:\\\\\\\\\\\" Basic realm=\\\"Paymos\\\"",
                "{\"note\":\"5'\"} Basic realm='Paymos'",
                "msg='5\"' Basic realm=\"Paymos\"",
                "'WWW-Authenticate: Basic realm=\"Paymos\"'",
                "Don't retry: Basic realm='Paymos'",
                "It's ok: Basic realm='Paymos'",
                "I'm sure: Basic realm='Paymos'",
                "I'd retry: Basic realm='Paymos'",
                "I'll retry: Basic realm='Paymos'",
                "I've tried: Basic realm='Paymos'",
                "We're ready: Basic realm='Paymos'",
                "client's challenge: Basic realm='Paymos'",
                "{\"msg\":\"line1\\nline2\"} Basic realm=\"Paymos\"",
                "\"unclosed line 1\nWWW-Authenticate: Basic realm=\"Paymos\""
        );
        for (String safe : mustPreserve) {
            assertEquals(safe, PaymosRedactor.redact(safe), "False positive on safe input: " + safe);
        }
    }

    @Test
    void quoteParityTracksPluralPossessivesOddEvenBackslashesAndRawOnlyNewlineReset() {
        List<Map.Entry<String, String>> mustRedact = List.of(
                Map.entry("users' msg='" + BASIC_WORD + " realm='x'", "realm="),
                Map.entry("users', msg='" + BASIC_WORD + " realm='x'", "realm="),
                Map.entry("b'" + BASIC_WORD + " realm='x'", "realm="),
                Map.entry("E'Auth: " + BASIC_WORD + " realm='x'", "realm="),
                Map.entry("N'Auth: " + BASIC_WORD + " realm='x'", "realm="),
                Map.entry("s'Auth: " + BASIC_WORD + " realm='x'", "realm="),
                Map.entry("t'Auth: " + BASIC_WORD + " realm='x'", "realm="),
                Map.entry("c'Auth: " + BASIC_WORD + " realm='x'", "realm="),
                Map.entry("msg'Auth: " + BASIC_WORD + " realm='x'", "realm="),
                Map.entry("msg='\"' \"Auth: " + BASIC_WORD + " realm=\" ok \" \"x\"", "realm="),
                Map.entry("msg='5\"' \"Auth: " + BASIC_WORD + " realm=\" ok \" \"x\"", "realm="),
                Map.entry("msg='a\"b' \"Auth: " + BASIC_WORD + " realm=\" ok \" \"x\"", "realm="),
                Map.entry("'unclosed \"Auth: " + BASIC_WORD + " realm=\" ok \" \"x\"", "realm="),
                Map.entry(BASIC_WORD + " realm=\"Paymos\"extra", "realm="),
                Map.entry("{\"msg\":\"" + BASIC_WORD + " realm='a'\",\"x\":\"1\"}", "realm="),
                Map.entry("{\"msg\":\"" + AUTH_HDR + ": " + BASIC_WORD + " realm=\",\"status\":\"401\"}", "realm="),
                Map.entry("{\"a\":\"\\\"path\\\":\\\"C:\\\\\\\\\\\" \\\"msg\\\":\\\"" + AUTH_HDR + ": "
                        + BASIC_WORD + " realm=\\\" ok \\\"x\\\"\"}", "realm="),
                Map.entry("\\\\\\\"Auth: " + BASIC_WORD + " realm=\\\\\\\" ok \\\\\\\"x\\\\\\\"", "realm="),
                Map.entry("{\"msg\":\"line1\\n" + AUTH_HDR + ": " + BASIC_WORD + " realm=\",\"status\":\"401\"}", "realm=")
        );
        for (Map.Entry<String, String> entry : mustRedact) {
            String out = PaymosRedactor.redact(entry.getKey());
            assertTrue(out.contains(RED), "Expected redaction for: " + entry.getKey() + " -> " + out);
            assertFalse(out.contains(entry.getValue()), "Leaked " + entry.getValue() + " -> " + out);
            assertEquals(out, PaymosRedactor.redact(out));
        }
    }

    @Test
    void kmpExplicitSecretMatchingHandlesCrLfControlScrubbedVariantsAndLinearTime() {
        assertEquals("leak " + RED + " end",
                PaymosRedactor.sanitizeForDisplay("leak my\u001b[0m\r\nsecret_99 end", "my\r\nsecret_99"));
        assertEquals("leak " + RED + " end",
                PaymosRedactor.sanitizeForDisplay("leak my\rsecret_99 end", "my\rsecret_99"));
        assertEquals("leak " + RED + " end",
                PaymosRedactor.sanitizeForDisplay("leak my\nsecret_99 end", "my\r\nsecret_99"));
        assertEquals("leak " + RED + " end",
                PaymosRedactor.sanitizeForDisplay("leak my\r\nsecret_99 end", "my\nsecret_99"));
        assertEquals("leak " + RED + " end",
                PaymosRedactor.sanitizeForDisplay("leak my\u001b[0m\u0001secret_99 end", "my\u0001secret_99"));

        // KMP adversarial near-match stress must execute strictly in O(N + M) (< 100ms).
        String repeatedA = "a".repeat(40_000);
        String adversarialSecret = "a".repeat(4_000) + "b";
        PaymosRedactor.redact("a".repeat(500), "a".repeat(100) + "b");
        long t0 = System.nanoTime();
        String out = PaymosRedactor.redact(repeatedA, adversarialSecret);
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        assertEquals(repeatedA, out);
        assertTrue(elapsedMs < 100L, "KMP adversarial scan took " + elapsedMs + "ms (expected < 100ms)");
    }

    @Test
    void multiPassEscapesAndDeepNestingFailClosed() {
        assertFalse(PaymosRedactor.redact("err \\U00000073k_test_eighthex99").contains("eighthex99"));
        assertFalse(PaymosRedactor.redact("err: sk%5Ftest%5Fhidden99").contains("hidden99"));
        assertFalse(PaymosRedactor.redact("err: \\u0073k_test_json_secret").contains("json_secret"));
        assertFalse(PaymosRedactor.redact("err: \\x73k_test_hex_secret").contains("hex_secret"));
        assertFalse(PaymosRedactor.redact("err: \\u{" + "0".repeat(40) + "73}k_test_braced99").contains("braced99"));

        String nested7 = "%25" + "25".repeat(6) + "73k_test_deep";
        assertEquals(RED, PaymosRedactor.redact(nested7));
        assertEquals("err " + BEARER_WORD + ":" + RED + " ok",
                PaymosRedactor.redact("err " + BEARER_WORD + ":eyJhbGciOiJIUzI1NiJ9.a.b ok"));
    }

    @Test
    void safeJsonRejectsExtremeBigDecimalExponentsWithoutDosAndValidatesExactLongs() {
        long t0 = System.nanoTime();
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"status\":1e500000000}"));
        assertEquals(
                Optional.empty(),
                PaymosProblemDetails.parseStrict("{\"status\":1e500000000,\"title\":\"Bad\",\"detail\":\"x\"}", null, List.of()));
        assertEquals(Optional.empty(), PaymosJson.getLong(Map.of("status", new BigDecimal("1e500000000")), "status"));
        assertEquals(Optional.empty(), PaymosJson.getLong(Map.of("status", new BigDecimal("1e-500000000")), "status"));
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        assertTrue(elapsedMs < 20L, "Extreme exponent guard took " + elapsedMs + "ms (expected < 20ms)");

        assertEquals(Optional.of(400L), PaymosJson.getLong(Map.of("status", new BigDecimal("4e2")), "status"));
        assertEquals(Optional.of(0L), PaymosJson.getLong(Map.of("status", new BigDecimal("0e500000000")), "status"));
        assertEquals(Optional.of(Long.MAX_VALUE), PaymosJson.getLong(Map.of("n", BigDecimal.valueOf(Long.MAX_VALUE)), "n"));
        assertEquals(Optional.empty(), PaymosJson.getLong(Map.of("n", new BigDecimal("9223372036854775808")), "n"));
        assertEquals(Optional.empty(), PaymosJson.getLong(Map.of("n", new BigDecimal("10.5")), "n"));

        // 500,000-digit numeric token must fail fast in < 20ms (no BigDecimal O(N^2) CPU DoS, M-1)
        String hugeNumberJson = "{\"status\":" + "9".repeat(500_000) + ",\"title\":\"Bad\"}";
        String mediumNumberJson = "{\"status\":" + "9".repeat(50_000) + ",\"title\":\"Bad\"}";
        // Warm up JIT cleanly on a small over-cap number
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject("{\"n\":" + "9".repeat(200) + "}"));
        PaymosProblemDetails.parseOrFallback(400, "{\"n\":" + "9".repeat(200) + "}", List.of());
        long tNum = System.nanoTime();
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parseObject(hugeNumberJson));
        PaymosProblemDetails mediumPd = PaymosProblemDetails.parseOrFallback(400, mediumNumberJson, List.of());
        PaymosProblemDetails hugePd = PaymosProblemDetails.parseOrFallback(400, hugeNumberJson, List.of());
        long hugeElapsedMs = (System.nanoTime() - tNum) / 1_000_000L;
        assertEquals(400, mediumPd.status());
        assertEquals(400, hugePd.status());
        assertTrue(hugeElapsedMs < 20L, "500k-digit JSON rejection took " + hugeElapsedMs + "ms (expected < 20ms)");
    }

    @Test
    void redactAndTruncateScrubsControlCharsAndAnsiFromEllipsis() {
        String out = PaymosRedactor.redactAndTruncate("hello world long message", 10, "\u001b[31m...\u0007");
        assertFalse(PaymosRedactor.containsControlChar(out));
        assertTrue(out.endsWith("..."));
        assertTrue(out.length() <= 10);
    }

    @Test
    void problemDetailsRedactsSecretsHandlesLoneSurrogatesAndNeverLeaksHtml() {
        String customSecret = "opaqueCustomSecretValue99";
        PaymosProblemDetails pd = PaymosProblemDetails.localError(
                400,
                "validation_failed",
                "Bad Request",
                "Rejected " + customSecret,
                null,
                List.of(new PaymosProblemDetails.FieldError("invalid_value", "field_" + customSecret, "Bad " + customSecret)),
                List.of(customSecret));
        String json = pd.toJson();
        assertFalse(json.contains(customSecret));
        assertTrue(json.contains(RED));

        String liveSecret = "sk_live_" + "Alpha99";
        PaymosProblemDetails fb = PaymosProblemDetails.parseOrFallback(
                502,
                "<html><body>Upstream leaked " + liveSecret + "</body></html>",
                List.of(liveSecret));
        assertEquals(502, fb.status());
        assertEquals("bad_gateway", fb.code());
        assertFalse(fb.detail().contains("<html>"));
        assertFalse(fb.detail().contains(liveSecret));

        String surrogateJson = "{\"type\":\"about:blank\",\"title\":\"Bad \\ud800\",\"status\":400,"
                + "\"detail\":\"Fail \\ud800 input\",\"code\":\"validation_failed\"}";
        PaymosProblemDetails parsed = PaymosProblemDetails.parseStrict(surrogateJson, 400, List.of()).orElseThrow();
        assertFalse(PaymosRedactor.containsUnpairedSurrogate(parsed.detail()));
        assertFalse(PaymosRedactor.containsUnpairedSurrogate(parsed.title()));

        assertEquals("****", PaymosRedactor.maskKey("abcd"));
        assertEquals("abcd****", PaymosRedactor.maskKey("abcde"));
        assertEquals("pk_test_****", PaymosRedactor.maskKey("pk_test_12345"));
    }
}
