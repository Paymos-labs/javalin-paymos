package io.paymos.javalin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

final class ConformanceVectorsTest {

    private static final String EXPECTED_CONTRACT_SHA256 =
            "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";

    private static byte[] contractBytes;
    private static Map<String, Object> contract;
    private static Map<String, Object> vectors;

    @BeforeAll
    static void loadContract() throws IOException {
        try (InputStream stream = ConformanceVectorsTest.class.getResourceAsStream("/contract.json")) {
            assertNotNull(stream, "Pinned src/test/resources/contract.json must be on the test classpath.");
            contractBytes = stream.readAllBytes();
        }
        String text = new String(contractBytes, StandardCharsets.UTF_8);
        contract = PaymosJson.parseObject(text);
        vectors = PaymosJson.getObject(contract, "vectors")
                .orElseThrow(() -> new AssertionError("Missing vectors object in contract.json"));
    }

    @Test
    void pinnedContractJsonMatchesExactSha256() throws NoSuchAlgorithmException {
        byte[] normalizedLf = new String(contractBytes, StandardCharsets.UTF_8)
                .replace("\r\n", "\n")
                .getBytes(StandardCharsets.UTF_8);
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(normalizedLf);
        String actualHex = HexFormat.of().formatHex(digest);
        assertEquals(EXPECTED_CONTRACT_SHA256, actualHex);
    }

    @Test
    void contractSchemaBaseUrlAndHttpErrorCategoriesMatchCatalog() {
        assertEquals(Optional.of(1L), PaymosJson.getLong(contract, "schema"));
        assertEquals(Optional.of(PaymosCatalog.API_BASE_URL), PaymosJson.getString(contract, "base_url"));
        Map<String, Object> errMap = PaymosJson.getObject(contract, "errors").orElseThrow();
        for (Map.Entry<String, Object> entry : errMap.entrySet()) {
            int code = Integer.parseInt(entry.getKey());
            assertEquals(Optional.of(entry.getValue().toString()), PaymosCatalog.httpErrorCategory(code));
        }
    }

    @Test
    void vector1PostSigningMatchesExactPinnedSignature() {
        Map<String, Object> vec = PaymosJson.getObject(vectors, "post_signing").orElseThrow();
        String apiKey = PaymosJson.getString(vec, "api_key").orElseThrow();
        String apiSecret = PaymosJson.getString(vec, "api_secret").orElseThrow();
        long ts = Long.parseLong(PaymosJson.getString(vec, "timestamp").orElseThrow());
        String method = PaymosJson.getString(vec, "method").orElseThrow();
        String path = PaymosJson.getString(vec, "path").orElseThrow();
        String query = PaymosJson.getString(vec, "query").orElseThrow();
        String body = PaymosJson.getString(vec, "body").orElseThrow();
        String expectedHash = PaymosJson.getString(vec, "body_sha256").orElseThrow();
        String expectedSig = PaymosJson.getString(vec, "signature").orElseThrow();
        String expectedAuth = PaymosJson.getString(vec, "authorization").orElseThrow();

        assertEquals("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", expectedSig);

        PaymosRequestSigner.SignedRequest signed = PaymosRequestSigner.signRequestRawQuery(
                apiKey, apiSecret, method, path, query, body, ts);
        assertEquals(expectedHash, signed.bodyHash());
        assertEquals(expectedSig, signed.signature());
        assertEquals(expectedAuth, signed.authorization());
        assertEquals(expectedAuth, signed.headers().get(PaymosCatalog.AUTHORIZATION_HEADER));
        assertEquals("1700000000", signed.headers().get(PaymosCatalog.REQUEST_TIMESTAMP_HEADER));
    }

    @Test
    void vector2PostEmptyBodySigningUsesEmptyBodyHash() {
        Map<String, Object> vec = PaymosJson.getObject(vectors, "post_empty_body_signing").orElseThrow();
        String apiKey = PaymosJson.getString(vec, "api_key").orElseThrow();
        String apiSecret = PaymosJson.getString(vec, "api_secret").orElseThrow();
        long ts = Long.parseLong(PaymosJson.getString(vec, "timestamp").orElseThrow());
        String method = PaymosJson.getString(vec, "method").orElseThrow();
        String path = PaymosJson.getString(vec, "path").orElseThrow();
        String body = PaymosJson.getString(vec, "body").orElseThrow();
        String expectedHash = PaymosJson.getString(vec, "body_sha256").orElseThrow();
        String expectedSig = PaymosJson.getString(vec, "signature").orElseThrow();
        String expectedAuth = PaymosJson.getString(vec, "authorization").orElseThrow();

        assertEquals("", expectedHash);
        assertEquals("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", expectedSig);

        PaymosRequestSigner.SignedRequest signed = PaymosRequestSigner.signRequestRawQuery(
                apiKey, apiSecret, method, path, "", body, ts);
        assertEquals("", signed.bodyHash());
        assertTrue(signed.stringToSign().endsWith("\n"));
        assertEquals(expectedSig, signed.signature());
        assertEquals(expectedAuth, signed.authorization());
    }

    @Test
    void vector3GetQuerySigningCanonicalizesRfc3986EncodeBeforeSort() {
        Map<String, Object> vec = PaymosJson.getObject(vectors, "get_query_signing").orElseThrow();
        String apiKey = PaymosJson.getString(vec, "api_key").orElseThrow();
        String apiSecret = PaymosJson.getString(vec, "api_secret").orElseThrow();
        long ts = Long.parseLong(PaymosJson.getString(vec, "timestamp").orElseThrow());
        String method = PaymosJson.getString(vec, "method").orElseThrow();
        String path = PaymosJson.getString(vec, "path").orElseThrow();
        String expectedQuery = PaymosJson.getString(vec, "query").orElseThrow();
        String expectedSig = PaymosJson.getString(vec, "signature").orElseThrow();

        assertEquals("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=", expectedSig);

        String builtQuery = PaymosRequestSigner.buildQuery(List.of(
                Map.entry("status", "paid_over"),
                Map.entry("project_id", "prj/a"),
                Map.entry("limit", "50"),
                Map.entry("status", "paid")
        ));
        assertEquals(expectedQuery, builtQuery);

        PaymosRequestSigner.SignedRequest signed = PaymosRequestSigner.signRequestRawQuery(
                apiKey, apiSecret, method, path, builtQuery, "", ts);
        assertEquals("", signed.bodyHash());
        assertEquals(expectedSig, signed.signature());
    }

    @Test
    void vector4WebhookMultiV1RotationHeaderVerifies() {
        Map<String, Object> vec = PaymosJson.getObject(vectors, "webhook").orElseThrow();
        String secret = PaymosJson.getString(vec, "secret").orElseThrow();
        long now = PaymosJson.getLong(vec, "now").orElseThrow();
        long tolerance = PaymosJson.getLong(vec, "tolerance_seconds").orElseThrow();
        String rawBody = PaymosJson.getString(vec, "raw_body").orElseThrow();
        String expectedSig = PaymosJson.getString(vec, "signature").orElseThrow();
        String header = PaymosJson.getString(vec, "header").orElseThrow();

        assertEquals("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", expectedSig);

        PaymosWebhookVerifier.VerificationResult res = PaymosWebhookVerifier.verifyAndParseEnvelope(
                secret,
                null,
                header,
                rawBody.getBytes(StandardCharsets.UTF_8),
                now,
                tolerance,
                true,
                PaymosWebhookVerifier.DEFAULT_MAX_PAYLOAD_BYTES);

        assertTrue(res.valid(), () -> "Expected valid webhook vector, got: " + res);
        assertEquals(0, res.matchedSecretIndex());
        assertEquals(1, res.matchedSignatureIndex());
        assertNotNull(res.event());
        assertEquals("evt_123", res.event().eventId());
        assertEquals("invoice.paid", res.event().eventType());
        assertEquals(1, res.event().version());
    }

    @Test
    @SuppressWarnings("unchecked")
    void vectors5Through20All16TonWebhookVectorsVerifyAndMatchExpectations() {
        Map<String, Object> tonObj = PaymosJson.getObject(vectors, "ton_webhooks").orElseThrow();
        String secret = PaymosJson.getString(tonObj, "secret").orElseThrow();
        long now = PaymosJson.getLong(tonObj, "now").orElseThrow();
        List<Object> tonVectors = PaymosJson.getArray(tonObj, "vectors").orElseThrow();
        assertEquals(16, tonVectors.size());

        for (Object item : tonVectors) {
            Map<String, Object> vec = (Map<String, Object>) item;
            String name = PaymosJson.getString(vec, "name").orElseThrow();
            String expectedEventId = PaymosJson.getString(vec, "event_id").orElseThrow();
            String expectedEventType = PaymosJson.getString(vec, "event_type").orElseThrow();
            int expectedVersion = PaymosJson.getLong(vec, "version").orElseThrow().intValue();
            String header = PaymosJson.getString(vec, "header").orElseThrow();
            String rawBody = PaymosJson.getString(vec, "raw_body").orElseThrow();
            List<Object> expects = PaymosJson.getArray(vec, "expect").orElseThrow();

            PaymosWebhookVerifier.VerificationResult res = PaymosWebhookVerifier.verifyAndParseEnvelope(
                    secret,
                    null,
                    header,
                    rawBody.getBytes(StandardCharsets.UTF_8),
                    now,
                    300L,
                    true,
                    PaymosWebhookVerifier.DEFAULT_MAX_PAYLOAD_BYTES);

            assertTrue(res.valid(), () -> "TON vector " + name + " failed: " + res);
            PaymosWebhookEvent ev = res.event();
            assertNotNull(ev, "TON vector " + name + " missing event");
            assertEquals(expectedEventId, ev.eventId(), name + " event_id");
            assertEquals(expectedEventType, ev.eventType(), name + " event_type");
            assertEquals(expectedVersion, ev.version(), name + " version");

            for (Object expItem : expects) {
                Map<String, Object> expMap = (Map<String, Object>) expItem;
                List<Object> pathObjs = PaymosJson.getArray(expMap, "path").orElseThrow();
                Object expectedVal = expMap.get("value");
                Object actual = resolvePath(ev.data(), pathObjs);
                assertEquals(expectedVal, actual, name + " path " + pathObjs);
            }
        }
    }

    @Test
    void problemDetailsFlatAndMultiConformanceVectorsParseStrictly() {
        Map<String, Object> pdObj = PaymosJson.getObject(vectors, "problem_details").orElseThrow();
        Map<String, Object> flatMap = PaymosJson.getObject(pdObj, "flat").orElseThrow();
        Map<String, Object> multiMap = PaymosJson.getObject(pdObj, "multi").orElseThrow();

        PaymosProblemDetails flat = PaymosProblemDetails.parseStrictMap(flatMap, 409, List.of()).orElseThrow();
        assertEquals("about:blank", flat.typeUri());
        assertEquals(409, flat.status());
        assertEquals("conflict", flat.code());
        assertEquals("client_request_id", flat.field());
        assertTrue(flat.errors().isEmpty());

        PaymosProblemDetails multi = PaymosProblemDetails.parseStrictMap(multiMap, 400, List.of()).orElseThrow();
        assertEquals("about:blank", multi.typeUri());
        assertEquals(400, multi.status());
        assertEquals("validation_failed", multi.code());
        assertEquals(1, multi.errors().size());
        PaymosProblemDetails.FieldError firstFieldErr = multi.errors().get(0);
        assertEquals("field_required", firstFieldErr.code());
        assertEquals("address", firstFieldErr.field());
        assertEquals("Required.", firstFieldErr.message());
    }

    @Test
    void invoiceProductPaymentUrlVectorsPassStrictCheckoutAllowlist() {
        Map<String, Object> invObj = PaymosJson.getObject(vectors, "invoices").orElseThrow();
        for (String key : List.of(
                "create_single_product",
                "create_multi_product",
                "legacy_without_products",
                "null_products")) {
            Map<String, Object> entry = PaymosJson.getObject(invObj, key).orElseThrow();
            Map<String, Object> resp = PaymosJson.getObject(entry, "response").orElseThrow();
            String paymentUrl = PaymosJson.getString(resp, "payment_url").orElseThrow();
            String statusWire = PaymosJson.getString(resp, "status").orElseThrow();
            assertTrue(PaymosCheckoutUrlValidator.isValidCheckoutUrl(paymentUrl), "Expected valid URL: " + paymentUrl);
            assertEquals(Optional.of(PaymosCatalog.InvoiceStatus.AWAITING_CLIENT),
                    PaymosCatalog.InvoiceStatus.fromWireValue(statusWire));
        }
    }

    @SuppressWarnings("unchecked")
    private static Object resolvePath(Map<String, Object> root, List<Object> path) {
        Object current = root;
        for (Object segObj : path) {
            String seg = segObj.toString();
            assertTrue(current instanceof Map<?, ?>, "Expected map at segment " + seg);
            Map<String, Object> map = (Map<String, Object>) current;
            assertTrue(map.containsKey(seg), "Missing key " + seg);
            current = map.get(seg);
        }
        return current;
    }
}
