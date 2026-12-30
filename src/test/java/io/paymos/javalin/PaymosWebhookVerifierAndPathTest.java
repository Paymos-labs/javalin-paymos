package io.paymos.javalin;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collection;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

final class PaymosWebhookVerifierAndPathTest {

    private static final String TYPO_SIG_HEADER = "X-" + "Paymos-Signature";

    @Test
    void zeroOracleVerificationOrderBodyCapHeaderSyntaxSkewAndDummyHmac() throws Exception {
        String bodyStr = "{\"event_id\":\"evt_1\",\"event_type\":\"invoice.paid\",\"version\":1,"
                + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\"}}";
        byte[] body = bodyStr.getBytes(StandardCharsets.UTF_8);
        String validSecret = "whsec_primary_key_1";
        String validSig = PaymosWebhookVerifier.generateHeader(validSecret, body, 1_700_000_000L);

        // 1. Oversize checked BEFORE secret (even when secret is missing)
        PaymosWebhookVerifier.VerificationResult oversizeNoSecret = PaymosWebhookVerifier.verify(
                List.of(), null, new byte[200], 1_700_000_000L, 300L, 100);
        assertFalse(oversizeNoSecret.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.PAYLOAD_TOO_LARGE, oversizeNoSecret.reason());

        // 2. Malformed header checked BEFORE secret
        PaymosWebhookVerifier.VerificationResult badHeaderNoSecret = PaymosWebhookVerifier.verify(
                List.of(), "t=0,v1=" + "a".repeat(64), body, 1_700_000_000L, 300L, 1_048_576);
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER, badHeaderNoSecret.reason());

        // 3. Skew checked BEFORE secret (tolerance=0 explicitly allowed!)
        PaymosWebhookVerifier.VerificationResult exactZeroOk = PaymosWebhookVerifier.verify(
                validSecret, null, validSig, body, 1_700_000_000L, 0L, 1_048_576);
        assertTrue(exactZeroOk.valid());

        PaymosWebhookVerifier.VerificationResult skewFailNoSecret = PaymosWebhookVerifier.verify(
                List.of(), validSig, body, 1_700_000_001L, 0L, 1_048_576);
        assertEquals(PaymosWebhookVerifier.FailureReason.TIMESTAMP_SKEW, skewFailNoSecret.reason());

        // 4. Missing/invalid secret runs dummy HMAC and fails closed (NEVER accepts non-prefixed dummy timing pad!)
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(
                "paymos-constant-work-timing-pad-00".getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        mac.update("1700000000.".getBytes(StandardCharsets.US_ASCII));
        mac.update(body);
        String dummySignedHeader = "t=1700000000,v1=" + HexFormat.of().formatHex(mac.doFinal());
        PaymosWebhookVerifier.VerificationResult missingSecret = PaymosWebhookVerifier.verify(
                List.of(), dummySignedHeader, body, 1_700_000_000L, 300L, 1_048_576);
        assertFalse(missingSecret.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_SECRET, missingSecret.reason());

        // 5. Rotated previous secret matches cleanly
        String prevSecret = "whsec_rotated_prev_2";
        String rotatedHeader = PaymosWebhookVerifier.generateRotatedHeader(
                "whsec_other_3", prevSecret, body, 1_700_000_000L);
        PaymosWebhookVerifier.VerificationResult rotOk = PaymosWebhookVerifier.verify(
                validSecret, prevSecret, rotatedHeader, body, 1_700_000_000L, 300L, 1_048_576);
        assertTrue(rotOk.valid());
        assertEquals(1, rotOk.matchedSecretIndex());
        assertEquals(1, rotOk.matchedSignatureIndex());
    }

    @Test
    void httpHeaderInspectionRejectsFramingAttacksContentEncodingTypoAliasAndDuplicates() {
        int cap = 1_048_576;

        // Oversized Content-Length -> PAYLOAD_TOO_LARGE (413)
        assertEquals(PaymosWebhookVerifier.FailureReason.PAYLOAD_TOO_LARGE,
                PaymosWebhookVerifier.inspectHttpHeaders(
                        List.of(Map.entry("Content-Length", "1048577")), cap).failureReason());

        // Duplicate Content-Length -> DUPLICATE_CONTENT_LENGTH (400)
        assertEquals(PaymosWebhookVerifier.FailureReason.DUPLICATE_CONTENT_LENGTH,
                PaymosWebhookVerifier.inspectHttpHeaders(
                        List.of(Map.entry("Content-Length", "10"), Map.entry("Content-Length", "10")), cap).failureReason());

        // Zero-padded Content-Length -> INVALID_CONTENT_LENGTH (400)
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_CONTENT_LENGTH,
                PaymosWebhookVerifier.inspectHttpHeaders(
                        List.of(Map.entry("Content-Length", "010")), cap).failureReason());

        // Comma-list Content-Length -> INVALID_CONTENT_LENGTH (400)
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_CONTENT_LENGTH,
                PaymosWebhookVerifier.inspectHttpHeaders(
                        List.of(Map.entry("Content-Length", "10, 10")), cap).failureReason());

        // CL + TE conflict -> INVALID_CONTENT_LENGTH (400)
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_CONTENT_LENGTH,
                PaymosWebhookVerifier.inspectHttpHeaders(
                        List.of(Map.entry("Content-Length", "10"), Map.entry("Transfer-Encoding", "chunked")), cap).failureReason());

        // Empty / comma-only / NBSP / invalid Transfer-Encoding -> INVALID_TRANSFER_ENCODING (400)
        for (String badTe : List.of("   ", ",", " , , ", "\u00A0", "chunked, \u00A0", "chunked, bad value")) {
            assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_TRANSFER_ENCODING,
                    PaymosWebhookVerifier.inspectHttpHeaders(
                            List.of(Map.entry("Transfer-Encoding", badTe)), cap).failureReason(),
                    "Expected INVALID_TRANSFER_ENCODING for: " + badTe);
        }
        assertTrue(PaymosWebhookVerifier.inspectHttpHeaders(
                List.of(Map.entry("Transfer-Encoding", "chunked")), cap).valid());
        assertTrue(PaymosWebhookVerifier.inspectHttpHeaders(
                List.of(Map.entry("Transfer-Encoding", "gzip, chunked")), cap).valid());

        // Non-identity Content-Encoding -> UNSUPPORTED_CONTENT_ENCODING (415)
        assertEquals(PaymosWebhookVerifier.FailureReason.UNSUPPORTED_CONTENT_ENCODING,
                PaymosWebhookVerifier.inspectHttpHeaders(
                        List.of(Map.entry("Content-Encoding", "gzip")), cap).failureReason());
        assertEquals(PaymosWebhookVerifier.FailureReason.UNSUPPORTED_CONTENT_ENCODING,
                PaymosWebhookVerifier.inspectHttpHeaders(
                        List.of(Map.entry("Content-Encoding", "identity, br")), cap).failureReason());
        assertEquals(PaymosWebhookVerifier.FailureReason.UNSUPPORTED_CONTENT_ENCODING,
                PaymosWebhookVerifier.inspectHttpHeaders(
                        List.of(Map.entry("Content-Encoding", "\u00A0identity")), cap).failureReason());
        assertTrue(PaymosWebhookVerifier.inspectHttpHeaders(
                List.of(Map.entry("Content-Encoding", "identity")), cap).valid());

        // Typo signature header alias -> FORBIDDEN_HEADER_ALIAS (400)
        assertEquals(PaymosWebhookVerifier.FailureReason.FORBIDDEN_HEADER_ALIAS,
                PaymosWebhookVerifier.inspectHttpHeaders(
                        List.of(
                                Map.entry("X-Webhook-Signature", "t=1700000000,v1=" + "a".repeat(64)),
                                Map.entry(TYPO_SIG_HEADER, "t=1700000000,v1=" + "a".repeat(64))),
                        cap).failureReason());

        // Duplicate X-Webhook-Signature -> DUPLICATE_SIGNATURE_HEADER (400)
        assertEquals(PaymosWebhookVerifier.FailureReason.DUPLICATE_SIGNATURE_HEADER,
                PaymosWebhookVerifier.inspectHttpHeaders(
                        List.of(
                                Map.entry("X-Webhook-Signature", "t=1700000000,v1=" + "a".repeat(64)),
                                Map.entry("x-webhook-signature", "t=1700000000,v1=" + "b".repeat(64))),
                        cap).failureReason());
    }

    @Test
    void streamingBodyCapStopsBeforeBufferingOversizedInput() throws IOException {
        // Exact boundary accepted
        byte[] exact = new byte[512];
        byte[] readExact = PaymosWebhookPlugin.readStreamLimited(new ByteArrayInputStream(exact), 512, 512L);
        assertArrayEquals(exact, readExact);

        // Huge/infinite stream aborted immediately after maxBodyBytes + 1 bytes read
        AtomicInteger totalBytesPulled = new AtomicInteger(0);
        InputStream hugeStream = new InputStream() {
            @Override
            public int read() {
                totalBytesPulled.incrementAndGet();
                return 'x';
            }

            @Override
            public int read(byte[] b, int off, int len) {
                int give = Math.min(len, 128);
                totalBytesPulled.addAndGet(give);
                return give;
            }
        };
        assertThrows(PaymosWebhookPlugin.PayloadTooLargeSignal.class,
                () -> PaymosWebhookPlugin.readStreamLimited(hugeStream, 512, null));
        assertTrue(totalBytesPulled.get() <= 513,
                "Expected streaming cap to stop at <= 513 bytes, pulled " + totalBytesPulled.get());

        // Content-Length mismatch rejected
        assertThrows(PaymosWebhookPlugin.ContentLengthMismatchSignal.class,
                () -> PaymosWebhookPlugin.readStreamLimited(new ByteArrayInputStream(new byte[10]), 512, 20L));
    }

    @Test
    void pathMatcherBlocksEncodedDotSegmentMatrixAndBackslashVariants() {
        PaymosPathMatcher matcher = new PaymosPathMatcher(List.of("/api/webhooks/paymos"));

        // Clean exact, trailing slash, and case variants match without smuggling
        assertEquals(new PaymosPathMatcher.MatchResult(true, false),
                matcher.matchRaw("", List.of("/api/webhooks/paymos")));
        assertEquals(new PaymosPathMatcher.MatchResult(true, false),
                matcher.matchRaw("", List.of("/api/webhooks/paymos/")));
        assertEquals(new PaymosPathMatcher.MatchResult(true, false),
                matcher.matchRaw("", List.of("/API/Webhooks/Paymos")));

        // Obfuscated/smuggled variants targeting the webhook path ALWAYS flag smugglingDetected=true
        List<String> smugglingPaths = List.of(
                "/%61pi/webhooks/paymos",
                "/%2561pi/webhooks/paymos",
                "/%61pi/%77ebhooks/%70aymos;x=%ff",
                "/%2525252525252561pi/%2525252525252577ebhooks/%2525252525252570aymos",
                "/x/../api/webhooks/paymos",
                "/api/./webhooks/paymos",
                "/api/webhooks/paymos;v=1",
                "/api//webhooks/paymos",
                "/api\\webhooks\\paymos",
                "/api/webhooks/paymos%2f"
        );
        for (String attackPath : smugglingPaths) {
            PaymosPathMatcher.MatchResult res = matcher.matchRaw("", List.of(attackPath));
            assertTrue(res.matched(), "Must match protected path for: " + attackPath);
            assertTrue(res.smugglingDetected(), "Must flag smuggling for: " + attackPath);
        }

        // Configured path validation rejects templates, wildcards, whitespace, non-ASCII, and URI delimiters
        for (String badConfigured : List.of(
                "/webhooks/{id}",
                "/webhooks/<id>",
                "/webhooks/*",
                "/webhooks/a b",
                "/webhooks/caf\u00e9",
                "/webhooks/paymos;v=1",
                "/webhooks/paymos?x=1",
                "/webhooks/paymos#frag",
                "/webhooks/paymos\\x")) {
            assertThrows(IllegalArgumentException.class,
                    () -> PaymosPathMatcher.normalizeConfiguredPath(badConfigured),
                    "Expected IllegalArgumentException for configured path: " + badConfigured);
        }

        // Unrelated paths pass straight through untouched
        assertEquals(new PaymosPathMatcher.MatchResult(false, false),
                matcher.matchRaw("", List.of("/health")));
        assertEquals(new PaymosPathMatcher.MatchResult(false, false),
                matcher.matchRaw("", List.of("/api/orders/123")));
    }

    @Test
    void webhookEventPreservesJsonNullDataValuesAndRejectsNullKeys() {
        String bodyStr = "{\"event_id\":\"evt_null_1\",\"event_type\":\"invoice.created\",\"version\":1,"
                + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_null_1\","
                + "\"external_order_id\":null,\"tx_hash\":null,\"meta\":{\"note\":null}}}";
        byte[] body = bodyStr.getBytes(StandardCharsets.UTF_8);
        String secret = "whsec_null_test_secret";
        String sig = PaymosWebhookVerifier.generateHeader(secret, body, 1_700_000_000L);

        PaymosWebhookVerifier.VerificationResult res = PaymosWebhookVerifier.verify(
                secret, null, sig, body, 1_700_000_000L, 300L, 1_048_576);
        assertTrue(res.valid());
        PaymosWebhookEvent ev = res.event();
        assertEquals("inv_null_1", ev.dataString("invoice_id"));
        assertTrue(ev.data().containsKey("external_order_id"));
        assertNull(ev.data().get("external_order_id"));
        assertNull(ev.dataString("external_order_id"));
        assertTrue(ev.data().containsKey("tx_hash"));
        assertNull(ev.data().get("tx_hash"));
        assertThrows(UnsupportedOperationException.class, () -> ev.data().put("x", "y"));

        Map<String, Object> withNullKey = new LinkedHashMap<>();
        withNullKey.put(null, "val");
        assertThrows(NullPointerException.class,
                () -> new PaymosWebhookEvent("e1", "invoice.paid", 1, 1_700_000_000L, withNullKey, "{}", 1_700_000_000L, false));
    }

    @Test
    void replayStoreOwnershipTokensPreventStaleRollbackAndRejectNonFiniteClock() {
        AtomicReference<Double> now = new AtomicReference<>(100.0d);
        InMemoryPaymosReplayStore store = new InMemoryPaymosReplayStore(10, 60L, now::get);

        // Thread A acquires evt_race at t=100
        Optional<String> tokenA = store.tryAcquireLease("evt_race");
        assertTrue(tokenA.isPresent());
        assertTrue(store.tryAcquireLease("evt_race").isEmpty());

        // Time advances past TTL -> Thread B acquires fresh claim for evt_race
        now.set(200.0d);
        Optional<String> tokenB = store.tryAcquireLease("evt_race");
        assertTrue(tokenB.isPresent());
        assertFalse(tokenA.get().equals(tokenB.get()));

        // Thread A's delayed rollback MUST NOT delete Thread B's fresh claim
        store.release("evt_race", tokenA.get());
        assertTrue(store.hasSeen("evt_race"), "Stale owner token must never delete newer claim");
        assertTrue(store.tryAcquireLease("evt_race").isEmpty());

        // Thread B's own owner token DOES release its claim
        store.release("evt_race", tokenB.get());
        assertFalse(store.hasSeen("evt_race"));

        // Non-finite clocks fail closed with IllegalStateException
        for (double badNow : new double[]{Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY}) {
            InMemoryPaymosReplayStore badClockStore = new InMemoryPaymosReplayStore(10, 60L, () -> badNow);
            assertThrows(IllegalStateException.class, () -> badClockStore.tryAcquireLease("evt_bad_clock"));
            assertThrows(IllegalStateException.class, () -> badClockStore.hasSeen("evt_bad_clock"));
            assertThrows(IllegalStateException.class, badClockStore::size);
        }
    }

    @Test
    void pluginConfigEagerlyRejectsNullPathsAndNullElements() {
        PaymosPluginConfig cfg = new PaymosPluginConfig();
        assertThrows(IllegalArgumentException.class, () -> cfg.path(null));
        assertThrows(IllegalArgumentException.class, () -> cfg.paths((String[]) null));
        assertThrows(IllegalArgumentException.class, () -> cfg.paths("/api/a", null));
        assertThrows(IllegalArgumentException.class, () -> cfg.paths((Collection<String>) null));
        assertThrows(IllegalArgumentException.class, () -> cfg.paths(Arrays.asList("/api/a", null)));
    }

    @Test
    void replayStoreEnforcesTtlBoundedEvictionBlankFailClosedAndRollback() {
        AtomicReference<Double> now = new AtomicReference<>(100.0d);
        InMemoryPaymosReplayStore store = new InMemoryPaymosReplayStore(2, 60L, now::get);

        // Fail closed on null/blank eventId
        assertThrows(IllegalArgumentException.class, () -> store.tryAcquire(null));
        assertThrows(IllegalArgumentException.class, () -> store.tryAcquire(""));
        assertThrows(IllegalArgumentException.class, () -> store.tryAcquire("   "));
        assertThrows(IllegalArgumentException.class, () -> NoopPaymosReplayStore.INSTANCE.tryAcquire(" "));

        assertTrue(store.tryAcquire("evt_1"));
        assertFalse(store.tryAcquire("evt_1")); // replay does not bump evt_1
        assertTrue(store.tryAcquire("evt_2"));
        assertTrue(store.tryAcquire("evt_3")); // capacity=2 evicts oldest evt_1, keeping fresh evt_2 & evt_3
        assertFalse(store.hasSeen("evt_1"));
        assertTrue(store.hasSeen("evt_2"));
        assertTrue(store.hasSeen("evt_3"));

        // Rollback releases evt_3 immediately
        store.release("evt_3");
        assertFalse(store.hasSeen("evt_3"));
        assertTrue(store.tryAcquire("evt_3"));

        // TTL expiry evicts evt_2 and evt_3
        now.set(200.0d);
        assertFalse(store.hasSeen("evt_2"));
        assertEquals(0, store.size());
    }

    @Test
    void inferWebhookSecretIsTestAndVerifyWithMatchedSecretHandleDeduplicationAndConflicts() {
        assertEquals(Boolean.FALSE, PaymosWebhookVerifier.inferWebhookSecretIsTest("whsec_live_abc123"));
        assertEquals(Boolean.TRUE, PaymosWebhookVerifier.inferWebhookSecretIsTest("whsec_test_abc123"));
        assertNull(PaymosWebhookVerifier.inferWebhookSecretIsTest("whsec_generic_abc123"));
        assertNull(PaymosWebhookVerifier.inferWebhookSecretIsTest("whsec_LIVE_abc123"));
        assertNull(PaymosWebhookVerifier.inferWebhookSecretIsTest("pk_live_not_whsec"));
        assertNull(PaymosWebhookVerifier.inferWebhookSecretIsTest(null));

        String bodyStr = "{\"event_id\":\"evt_env_1\",\"event_type\":\"invoice.paid\",\"version\":1,"
                + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"is_test\":false}}";
        byte[] body = bodyStr.getBytes(StandardCharsets.UTF_8);
        String liveSecret = "whsec_live_primary_001";
        String testSecret = "whsec_test_rotated_002";
        String genericSecret = "whsec_generic_003";

        // 1. Duplicate secret before rotated whsec_test_* secret: normalizeSecrets deduplicates,
        // and verifyWithMatchedSecret MUST still resolve matchedSecretIsTest == Boolean.TRUE!
        String sigTest = PaymosWebhookVerifier.generateHeader(testSecret, body, 1_700_000_000L);
        PaymosWebhookVerifier.MatchedVerificationResult dedupRotated = PaymosWebhookVerifier.verifyWithMatchedSecret(
                List.of(liveSecret, liveSecret, testSecret),
                sigTest,
                body,
                1_700_000_000L,
                300L,
                1_048_576);
        assertTrue(dedupRotated.result().valid());
        assertEquals(1, dedupRotated.result().matchedSecretIndex());
        assertEquals(Boolean.TRUE, dedupRotated.matchedSecretIsTest());
        assertFalse(dedupRotated.environmentConflict());

        // 2. Explicit whsec_live_* primary match -> Boolean.FALSE
        String sigLive = PaymosWebhookVerifier.generateHeader(liveSecret, body, 1_700_000_000L);
        PaymosWebhookVerifier.MatchedVerificationResult liveMatch = PaymosWebhookVerifier.verifyWithMatchedSecret(
                liveSecret, genericSecret, sigLive, body, 1_700_000_000L, 300L, 1_048_576);
        assertTrue(liveMatch.result().valid());
        assertEquals(0, liveMatch.result().matchedSecretIndex());
        assertEquals(Boolean.FALSE, liveMatch.matchedSecretIsTest());
        assertFalse(liveMatch.environmentConflict());

        // 3. Generic unprefixed whsec_* match -> null
        String sigGeneric = PaymosWebhookVerifier.generateHeader(genericSecret, body, 1_700_000_000L);
        PaymosWebhookVerifier.MatchedVerificationResult genericMatch = PaymosWebhookVerifier.verifyWithMatchedSecret(
                genericSecret, null, sigGeneric, body, 1_700_000_000L, 300L, 1_048_576);
        assertTrue(genericMatch.result().valid());
        assertNull(genericMatch.matchedSecretIsTest());
        assertFalse(genericMatch.environmentConflict());

        // 4. Dual-v1 header simultaneously matching whsec_live_* and whsec_test_* flags environmentConflict
        String dualConflictSig = PaymosWebhookVerifier.generateRotatedHeader(
                liveSecret, testSecret, body, 1_700_000_000L);
        PaymosWebhookVerifier.MatchedVerificationResult conflictRes = PaymosWebhookVerifier.verifyWithMatchedSecret(
                List.of(liveSecret, testSecret),
                dualConflictSig,
                body,
                1_700_000_000L,
                300L,
                1_048_576);
        assertTrue(conflictRes.result().valid());
        assertNull(conflictRes.matchedSecretIsTest());
        assertTrue(conflictRes.environmentConflict());

        // 5. ProblemDetails 403 environment_mismatch helper
        PaymosProblemDetails pd = PaymosProblemDetails.environmentMismatch();
        assertEquals(403, pd.status());
        assertEquals("Forbidden", pd.title());
        assertEquals("environment_mismatch", pd.code());
        assertEquals("https://paymos.io/docs/errors/codes#environment_mismatch", pd.typeUri());
    }
}
