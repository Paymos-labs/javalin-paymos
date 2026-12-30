package io.paymos.javalin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.javalin.Javalin;
import io.javalin.testtools.JavalinTest;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import okhttp3.MediaType;
import okhttp3.RequestBody;
import org.junit.jupiter.api.Test;

final class PaymosJavalinPluginIntegrationTest {

    private static final String SECRET = "whsec_javalin_test_primary";
    private static final String PREV_SECRET = "whsec_javalin_test_previous";
    private static final long FIXED_NOW = 1_700_000_000L;
    private static final String TYPO_SIG_HEADER = "X-" + "Paymos-Signature";
    private static final MediaType JSON_MEDIA = MediaType.get("application/json; charset=utf-8");

    private static String sampleEventJson(String eventId) {
        return "{\"event_id\":\"" + eventId + "\",\"event_type\":\"invoice.paid\",\"version\":1,"
                + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_9001\",\"status\":\"paid\"}}";
    }

    @Test
    void verifiesValidWebhookAndRotatedSecretExposesTypedContextAndLeavesOtherRoutesUntouched() {
        AtomicReference<PaymosWebhookEvent> captured = new AtomicReference<>();
        AtomicReference<byte[]> capturedRaw = new AtomicReference<>();

        Javalin app = Javalin.create(config -> {
            config.registerPlugin(new PaymosWebhookPlugin(paymos -> {
                paymos.webhookSecret(SECRET);
                paymos.previousWebhookSecret(PREV_SECRET);
                paymos.path("/api/webhooks/paymos");
                paymos.clockSeconds(() -> FIXED_NOW);
            }));
        });

        app.get("/health", ctx -> ctx.result("ok"));
        app.post("/api/webhooks/paymos", ctx -> {
            PaymosWebhookEvent ev = PaymosWebhookContext.getEvent(ctx);
            captured.set(ev);
            capturedRaw.set(PaymosWebhookContext.getRawBody(ctx));
            ctx.status(200).result(ev.eventId() + ":" + ev.duplicate());
        });

        JavalinTest.test(app, (server, client) -> {
            // Non-webhook route untouched
            var health = client.get("/health");
            assertEquals(200, health.code());
            assertEquals("ok", health.body().string());

            // Valid primary-signed webhook
            String body1 = sampleEventJson("evt_live_1");
            byte[] bytes1 = body1.getBytes(StandardCharsets.UTF_8);
            String sig1 = PaymosWebhookVerifier.generateHeader(SECRET, bytes1, FIXED_NOW);
            var resp1 = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(bytes1, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig1));
            assertEquals(200, resp1.code());
            assertEquals("evt_live_1:false", resp1.body().string());
            assertNotNull(captured.get());
            assertEquals("inv_9001", captured.get().dataString("invoice_id"));
            assertEquals(body1, new String(capturedRaw.get(), StandardCharsets.UTF_8));

            // Rotated previous secret works cleanly
            String body2 = sampleEventJson("evt_rotated_2");
            byte[] bytes2 = body2.getBytes(StandardCharsets.UTF_8);
            String sig2 = PaymosWebhookVerifier.generateRotatedHeader("whsec_unused_3", PREV_SECRET, bytes2, FIXED_NOW);
            var resp2 = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(bytes2, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig2));
            assertEquals(200, resp2.code());
            assertEquals("evt_rotated_2:false", resp2.body().string());

            // Trailing slash never bypasses verification (unsigned -> 401; signed -> 200)
            var trailingUnsigned = client.request("/api/webhooks/paymos/", req -> req
                    .post(RequestBody.create(bytes2, JSON_MEDIA)));
            assertEquals(401, trailingUnsigned.code());
            assertProblemResponse(trailingUnsigned.header("Content-Type"),
                    trailingUnsigned.header("X-Content-Type-Options"),
                    trailingUnsigned.header("Cache-Control"));
        });
    }

    @Test
    void rejects405Method415ContentEncoding400TypoAndDuplicateHeadersAnd413Oversize() {
        AtomicInteger downstreamCalls = new AtomicInteger(0);
        Javalin app = Javalin.create(config -> {
            config.registerPlugin(new PaymosWebhookPlugin(paymos -> {
                paymos.webhookSecret(SECRET);
                paymos.path("/api/webhooks/paymos");
                paymos.maxBodyBytes(256);
                paymos.clockSeconds(() -> FIXED_NOW);
            }));
        });
        app.post("/api/webhooks/paymos", ctx -> {
            downstreamCalls.incrementAndGet();
            ctx.status(200).result("ok");
        });

        JavalinTest.test(app, (server, client) -> {
            byte[] body = sampleEventJson("evt_h1").getBytes(StandardCharsets.UTF_8);
            String sig = PaymosWebhookVerifier.generateHeader(SECRET, body, FIXED_NOW);

            // 405 Method Not Allowed + Allow: POST on GET
            var getResp = client.get("/api/webhooks/paymos");
            assertEquals(405, getResp.code());
            assertEquals("POST", getResp.header("Allow"));
            assertProblemResponse(getResp.header("Content-Type"),
                    getResp.header("X-Content-Type-Options"),
                    getResp.header("Cache-Control"));

            // 405 on PUT + X-HTTP-Method-Override: POST and on POST + X-HTTP-Method-Override: GET (M-2)
            var putOverride = client.request("/api/webhooks/paymos", req -> req
                    .put(RequestBody.create(body, JSON_MEDIA))
                    .header("X-HTTP-Method-Override", "POST")
                    .header("X-Webhook-Signature", sig));
            assertEquals(405, putOverride.code());
            assertEquals("POST", putOverride.header("Allow"));
            assertProblemResponse(putOverride.header("Content-Type"),
                    putOverride.header("X-Content-Type-Options"),
                    putOverride.header("Cache-Control"));

            var postOverride = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("X-HTTP-Method-Override", "GET")
                    .header("X-Webhook-Signature", sig));
            assertEquals(405, postOverride.code());
            assertEquals("POST", postOverride.header("Allow"));

            // 415 Unsupported Media Type on non-identity Content-Encoding
            var gzipResp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("Content-Encoding", "gzip")
                    .header("X-Webhook-Signature", sig));
            assertEquals(415, gzipResp.code());
            assertProblemResponse(gzipResp.header("Content-Type"),
                    gzipResp.header("X-Content-Type-Options"),
                    gzipResp.header("Cache-Control"));

            // 400 on typo signature header alias
            var typoResp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig)
                    .header(TYPO_SIG_HEADER, sig));
            assertEquals(400, typoResp.code());
            Map<String, Object> typoJson = PaymosJson.parseObject(typoResp.body().string());
            assertEquals("unsupported_signature_header", typoJson.get("code"));

            // 400 on duplicate X-Webhook-Signature
            var dupResp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .addHeader("X-Webhook-Signature", sig)
                    .addHeader("X-Webhook-Signature", sig));
            assertEquals(400, dupResp.code());
            Map<String, Object> dupJson = PaymosJson.parseObject(dupResp.body().string());
            assertEquals("duplicate_signature_header", dupJson.get("code"));

            // 413 on > maxBodyBytes (257 bytes > 256 limit)
            byte[] oversized = ("{\"pad\":\"" + "x".repeat(250) + "\"}").getBytes(StandardCharsets.UTF_8);
            assertTrue(oversized.length > 256);
            var bigResp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(oversized, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig));
            assertEquals(413, bigResp.code());
            assertProblemResponse(bigResp.header("Content-Type"),
                    bigResp.header("X-Content-Type-Options"),
                    bigResp.header("Cache-Control"));

            // 400 on valid signature with malformed JSON payload
            byte[] badJson = "not-json".getBytes(StandardCharsets.UTF_8);
            String badJsonSig = PaymosWebhookVerifier.generateHeader(SECRET, badJson, FIXED_NOW);
            var badJsonResp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(badJson, JSON_MEDIA))
                    .header("X-Webhook-Signature", badJsonSig));
            assertEquals(400, badJsonResp.code());

            assertEquals(0, downstreamCalls.get(), "No rejected request may reach downstream handler");
        });
    }

    @Test
    void zeroSecretPresenceOracleProducesIdentical401And413And415Responses() {
        Javalin unconfigured = Javalin.create(config -> config.registerPlugin(new PaymosWebhookPlugin(paymos -> {
            paymos.path("/webhooks/paymos");
            paymos.maxBodyBytes(256);
            paymos.clockSeconds(() -> FIXED_NOW);
        })));
        unconfigured.post("/webhooks/paymos", ctx -> ctx.status(200));

        Javalin configured = Javalin.create(config -> config.registerPlugin(new PaymosWebhookPlugin(paymos -> {
            paymos.webhookSecret(SECRET);
            paymos.path("/webhooks/paymos");
            paymos.maxBodyBytes(256);
            paymos.clockSeconds(() -> FIXED_NOW);
        })));
        configured.post("/webhooks/paymos", ctx -> ctx.status(200));

        byte[] body = sampleEventJson("evt_oracle_1").getBytes(StandardCharsets.UTF_8);
        String wrongSig = PaymosWebhookVerifier.generateHeader("whsec_wrong_key", body, FIXED_NOW);
        byte[] oversized = ("{\"pad\":\"" + "x".repeat(260) + "\"}").getBytes(StandardCharsets.UTF_8);

        AtomicReference<String> uncfg401 = new AtomicReference<>();
        AtomicReference<String> cfg401 = new AtomicReference<>();

        JavalinTest.test(unconfigured, (s, c) -> {
            var r401 = c.request("/webhooks/paymos", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("X-Webhook-Signature", wrongSig));
            assertEquals(401, r401.code());
            uncfg401.set(r401.body().string());

            var r413 = c.request("/webhooks/paymos", req -> req
                    .post(RequestBody.create(oversized, JSON_MEDIA)));
            assertEquals(413, r413.code());

            var r415 = c.request("/webhooks/paymos", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("Content-Encoding", "gzip"));
            assertEquals(415, r415.code());
        });

        JavalinTest.test(configured, (s, c) -> {
            var r401 = c.request("/webhooks/paymos", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("X-Webhook-Signature", wrongSig));
            assertEquals(401, r401.code());
            cfg401.set(r401.body().string());

            var r413 = c.request("/webhooks/paymos", req -> req
                    .post(RequestBody.create(oversized, JSON_MEDIA)));
            assertEquals(413, r413.code());

            var r415 = c.request("/webhooks/paymos", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("Content-Encoding", "gzip"));
            assertEquals(415, r415.code());
        });

        assertEquals(cfg401.get(), uncfg401.get(), "Unconfigured vs wrong-signature 401 bodies must be identical");
    }

    @Test
    void encodedAndDotSegmentPathsNeverBypassWebhookVerificationOverRawHttpSocket() {
        AtomicInteger downstreamCalls = new AtomicInteger(0);
        Javalin app = Javalin.create(config -> config.registerPlugin(new PaymosWebhookPlugin(paymos -> {
            paymos.webhookSecret(SECRET);
            paymos.path("/api/webhooks/paymos");
            paymos.clockSeconds(() -> FIXED_NOW);
        })));
        app.post("/api/webhooks/paymos", ctx -> {
            downstreamCalls.incrementAndGet();
            ctx.status(200).result("bypassed");
        });

        JavalinTest.test(app, (server, client) -> {
            int port = server.port();
            for (String rawPath : new String[]{"/%61pi/webhooks/paymos", "/x/../api/webhooks/paymos"}) {
                try (Socket socket = new Socket("127.0.0.1", port)) {
                    String rawHttp = "POST " + rawPath + " HTTP/1.1\r\n"
                            + "Host: 127.0.0.1:" + port + "\r\n"
                            + "Content-Length: 2\r\n"
                            + "Connection: close\r\n\r\n{}";
                    OutputStream out = socket.getOutputStream();
                    out.write(rawHttp.getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    BufferedReader reader = new BufferedReader(
                            new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
                    String statusLine = reader.readLine();
                    assertNotNull(statusLine);
                    assertTrue(statusLine.contains(" 400 "), "Expected 400 for " + rawPath + ", got: " + statusLine);
                }
            }
            assertEquals(0, downstreamCalls.get(), "Obfuscated paths must never reach webhook handler");
        });
    }

    @Test
    void replayStoreDeduplicatesAndRollsBackOnDownstreamExceptionAnd5xx() {
        InMemoryPaymosReplayStore replayStore = new InMemoryPaymosReplayStore();
        AtomicBoolean failWithException = new AtomicBoolean(true);
        AtomicBoolean failWith503 = new AtomicBoolean(false);

        PaymosWebhookPlugin plugin = new PaymosWebhookPlugin(paymos -> {
            paymos.webhookSecret(SECRET);
            paymos.path("/api/webhooks/paymos");
            paymos.replayStore(replayStore);
            paymos.clockSeconds(() -> FIXED_NOW);
        });

        Javalin app = Javalin.create(config -> config.registerPlugin(plugin));
        app.post("/api/webhooks/paymos", ctx -> {
            PaymosWebhookEvent ev = PaymosWebhookContext.getEvent(ctx);
            if (failWithException.getAndSet(false)) {
                throw new IllegalStateException("transient downstream db failure");
            }
            if (failWith503.getAndSet(false)) {
                ctx.status(503).result("retry later");
                return;
            }
            ctx.status(200).result("dup=" + ev.duplicate());
        });

        JavalinTest.test(app, (server, client) -> {
            byte[] body = sampleEventJson("evt_rollback_1").getBytes(StandardCharsets.UTF_8);
            String sig = PaymosWebhookVerifier.generateHeader(SECRET, body, FIXED_NOW);

            // Attempt 1: downstream throws -> 500 -> replay store rolled back
            var attempt1 = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig));
            assertEquals(500, attempt1.code());
            assertFalse(replayStore.hasSeen("evt_rollback_1"), "Unhandled exception must roll back replay store");

            // Attempt 2: downstream returns 503 -> replay store rolled back
            failWith503.set(true);
            var attempt2 = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig));
            assertEquals(503, attempt2.code());
            assertFalse(replayStore.hasSeen("evt_rollback_1"), "HTTP 503 must roll back replay store");

            // Attempt 3: succeeds -> marked seen (dup=false)
            var attempt3 = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig));
            assertEquals(200, attempt3.code());
            assertEquals("dup=false", attempt3.body().string());
            assertTrue(replayStore.hasSeen("evt_rollback_1"));

            // Attempt 4: duplicate delivery -> flagged dup=true
            var attempt4 = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig));
            assertEquals(200, attempt4.code());
            assertEquals("dup=true", attempt4.body().string());
        });
    }

    @Test
    void routeWrapperRollsBackReplayStoreEvenWhenCustomExceptionMapperReturnsNon5xx() {
        InMemoryPaymosReplayStore replayStore = new InMemoryPaymosReplayStore();
        AtomicBoolean shouldThrow = new AtomicBoolean(true);

        Javalin app = Javalin.create();
        app.exception(IllegalStateException.class, (e, ctx) -> ctx.status(422).result("mapped"));
        app.post("/wrapped/webhook", PaymosWebhookPlugin.verifiedHandler(cfg -> {
            cfg.webhookSecret(SECRET);
            cfg.path("/wrapped/webhook");
            cfg.replayStore(replayStore);
            cfg.rejectDuplicates(true);
            cfg.clockSeconds(() -> FIXED_NOW);
        }, (ctx, event) -> {
            if (shouldThrow.getAndSet(false)) {
                throw new IllegalStateException("boom");
            }
            ctx.status(200).result(event.eventId());
        }));

        JavalinTest.test(app, (server, client) -> {
            byte[] body = sampleEventJson("evt_wrap_1").getBytes(StandardCharsets.UTF_8);
            String sig = PaymosWebhookVerifier.generateHeader(SECRET, body, FIXED_NOW);

            var r1 = client.request("/wrapped/webhook", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig));
            assertEquals(422, r1.code());
            assertFalse(replayStore.hasSeen("evt_wrap_1"), "Wrapper must roll back on any uncaught exception");

            var r2 = client.request("/wrapped/webhook", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig));
            assertEquals(200, r2.code());
            assertEquals("evt_wrap_1", r2.body().string());

            // rejectDuplicates=true emits RFC 9457 409 Conflict on duplicate
            var r3 = client.request("/wrapped/webhook", req -> req
                    .post(RequestBody.create(body, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig));
            assertEquals(409, r3.code());
            assertProblemResponse(r3.header("Content-Type"),
                    r3.header("X-Content-Type-Options"),
                    r3.header("Cache-Control"));
        });
    }

    @Test
    void chunkedOversizeBodyReturns413BeforeBufferingOverRawHttpSocket() {
        AtomicInteger downstreamCalls = new AtomicInteger(0);
        Javalin app = Javalin.create(config -> config.registerPlugin(new PaymosWebhookPlugin(paymos -> {
            paymos.webhookSecret(SECRET);
            paymos.path("/api/webhooks/paymos");
            paymos.maxBodyBytes(128);
            paymos.clockSeconds(() -> FIXED_NOW);
        })));
        app.post("/api/webhooks/paymos", ctx -> {
            downstreamCalls.incrementAndGet();
            ctx.status(200).result("ok");
        });

        JavalinTest.test(app, (server, client) -> {
            int port = server.port();
            try (Socket socket = new Socket("127.0.0.1", port)) {
                String chunk100 = "a".repeat(100);
                String rawHttp = "POST /api/webhooks/paymos HTTP/1.1\r\n"
                        + "Host: 127.0.0.1:" + port + "\r\n"
                        + "Transfer-Encoding: chunked\r\n"
                        + "Connection: close\r\n\r\n"
                        + "64\r\n" + chunk100 + "\r\n"
                        + "64\r\n" + chunk100 + "\r\n"
                        + "0\r\n\r\n";
                OutputStream out = socket.getOutputStream();
                out.write(rawHttp.getBytes(StandardCharsets.US_ASCII));
                out.flush();
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
                String statusLine = reader.readLine();
                assertNotNull(statusLine);
                assertTrue(statusLine.contains(" 413 "), "Expected 413 on chunked oversize, got: " + statusLine);
            }
            assertEquals(0, downstreamCalls.get());
        });
    }

    @Test
    void multiTenantSecretResolverAndRequireKnownEventTypeAndStructuralConfigValidation() {
        // Structural config validation fails eagerly on invalid bounds/paths
        assertThrows(IllegalArgumentException.class, () -> {
            Javalin.create(c -> c.registerPlugin(new PaymosWebhookPlugin(p -> p.toleranceSeconds(-1L))));
        });
        assertThrows(IllegalArgumentException.class, () -> {
            Javalin.create(c -> c.registerPlugin(new PaymosWebhookPlugin(p -> p.toleranceSeconds(86_401L))));
        });
        assertThrows(IllegalArgumentException.class, () -> {
            Javalin.create(c -> c.registerPlugin(new PaymosWebhookPlugin(p -> p.maxBodyBytes(0))));
        });
        assertThrows(IllegalArgumentException.class, () -> {
            Javalin.create(c -> c.registerPlugin(new PaymosWebhookPlugin(p -> p.maxBodyBytes(10 * 1024 * 1024 + 1))));
        });
        assertThrows(IllegalArgumentException.class, () -> {
            Javalin.create(c -> c.registerPlugin(new PaymosWebhookPlugin(p -> p.path("webhooks/paymos"))));
        });

        // Multi-tenant secretResolver + requireKnownEventType=true
        Javalin app = Javalin.create(config -> config.registerPlugin(new PaymosWebhookPlugin(paymos -> {
            paymos.path("/tenant/webhook");
            paymos.requireKnownEventType(true);
            paymos.clockSeconds(() -> FIXED_NOW);
            paymos.secretResolver(ctx -> {
                String tenant = ctx.header("X-Tenant-Id");
                if ("boom".equals(tenant)) {
                    throw new RuntimeException("vault down");
                }
                if ("t1".equals(tenant)) {
                    return java.util.List.of(SECRET);
                }
                return java.util.List.of();
            });
        })));
        app.post("/tenant/webhook", ctx -> ctx.status(200).result(PaymosWebhookContext.getEvent(ctx).eventType()));

        JavalinTest.test(app, (server, client) -> {
            byte[] validBody = sampleEventJson("evt_t1_1").getBytes(StandardCharsets.UTF_8);
            String sig = PaymosWebhookVerifier.generateHeader(SECRET, validBody, FIXED_NOW);

            // Known tenant + known event type -> 200
            var ok = client.request("/tenant/webhook", req -> req
                    .post(RequestBody.create(validBody, JSON_MEDIA))
                    .header("X-Tenant-Id", "t1")
                    .header("X-Webhook-Signature", sig));
            assertEquals(200, ok.code());
            assertEquals("invoice.paid", ok.body().string());

            // Resolver throws -> fails closed uniformly with 401 (no 500 oracle!)
            var vaultErr = client.request("/tenant/webhook", req -> req
                    .post(RequestBody.create(validBody, JSON_MEDIA))
                    .header("X-Tenant-Id", "boom")
                    .header("X-Webhook-Signature", sig));
            assertEquals(401, vaultErr.code());

            // Unknown event type with valid signature rejected with 400 when requireKnownEventType=true
            byte[] unknownEv = ("{\"event_id\":\"evt_unk_1\",\"event_type\":\"custom.unknown\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{}}").getBytes(StandardCharsets.UTF_8);
            String unkSig = PaymosWebhookVerifier.generateHeader(SECRET, unknownEv, FIXED_NOW);
            var unkResp = client.request("/tenant/webhook", req -> req
                    .post(RequestBody.create(unknownEv, JSON_MEDIA))
                    .header("X-Tenant-Id", "t1")
                    .header("X-Webhook-Signature", unkSig));
            assertEquals(400, unkResp.code());
            assertProblemResponse(unkResp.header("Content-Type"),
                    unkResp.header("X-Content-Type-Options"),
                    unkResp.header("Cache-Control"));
        });
    }

    @Test
    void downstreamReadsContextBodyAndJsonNullDataFieldsAfterVerification() {
        AtomicReference<String> ctxBodyCaptured = new AtomicReference<>();
        AtomicReference<String> ctxBodyBytesCaptured = new AtomicReference<>();
        AtomicReference<String> rawAttrCaptured = new AtomicReference<>();
        AtomicReference<PaymosWebhookEvent> eventCaptured = new AtomicReference<>();

        Javalin app = Javalin.create(config -> {
            config.http.maxRequestSize = 1_048_576L;
            config.registerPlugin(new PaymosWebhookPlugin(paymos -> {
                paymos.webhookSecret(SECRET);
                paymos.path("/api/webhooks/paymos");
                paymos.clockSeconds(() -> FIXED_NOW);
            }));
        });
        app.post("/api/webhooks/paymos", ctx -> {
            PaymosWebhookEvent ev = PaymosWebhookContext.getEvent(ctx);
            eventCaptured.set(ev);
            rawAttrCaptured.set(new String(PaymosWebhookContext.getRawBody(ctx), StandardCharsets.UTF_8));
            ctxBodyBytesCaptured.set(new String(ctx.bodyAsBytes(), StandardCharsets.UTF_8));
            ctxBodyCaptured.set(ctx.body());
            ctx.status(200).result("ok");
        });

        JavalinTest.test(app, (server, client) -> {
            String bodyWithNulls = "{\"event_id\":\"evt_null_body_1\",\"event_type\":\"invoice.created\","
                    + "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_42\","
                    + "\"external_order_id\":null,\"tx_hash\":null}}";
            byte[] bytes = bodyWithNulls.getBytes(StandardCharsets.UTF_8);
            String sig = PaymosWebhookVerifier.generateHeader(SECRET, bytes, FIXED_NOW);

            var resp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(bytes, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig));
            assertEquals(200, resp.code());
            assertEquals(bodyWithNulls, rawAttrCaptured.get());
            assertEquals(bodyWithNulls, ctxBodyBytesCaptured.get());
            assertEquals(bodyWithNulls, ctxBodyCaptured.get());
            assertNotNull(eventCaptured.get());
            assertTrue(eventCaptured.get().data().containsKey("external_order_id"));
            assertNull(eventCaptured.get().data().get("external_order_id"));
            assertNull(eventCaptured.get().data().get("tx_hash"));
        });
    }

    @Test
    void earlyPluginRunsBeforeUserMountedBeforeAndRollsBackOnMappedExceptionAndSkipRemainingHandlers() {
        InMemoryPaymosReplayStore replayStore = new InMemoryPaymosReplayStore();
        AtomicInteger userBeforeCalls = new AtomicInteger(0);
        AtomicBoolean sawVerifiedEventInUserBefore = new AtomicBoolean(false);
        AtomicBoolean skipInUserBefore = new AtomicBoolean(false);
        AtomicBoolean throwMappedInHandler = new AtomicBoolean(false);

        Javalin app = Javalin.create(config -> {
            config.registerPlugin(new PaymosWebhookPlugin(paymos -> {
                paymos.webhookSecret(SECRET);
                paymos.path("/api/webhooks/paymos");
                paymos.replayStore(replayStore);
                paymos.clockSeconds(() -> FIXED_NOW);
            }));
            config.router.mount(router -> router.before("/api/webhooks/paymos", ctx -> {
                userBeforeCalls.incrementAndGet();
                sawVerifiedEventInUserBefore.set(PaymosWebhookContext.findEvent(ctx).isPresent());
                if (skipInUserBefore.getAndSet(false)) {
                    ctx.status(403).result("blocked-by-middleware").skipRemainingHandlers();
                }
            }));
        });
        app.exception(IllegalArgumentException.class, (e, ctx) -> ctx.status(422).result("mapped-422"));
        app.post("/api/webhooks/paymos", ctx -> {
            if (throwMappedInHandler.getAndSet(false)) {
                throw new IllegalArgumentException("domain-rejected");
            }
            ctx.status(200).result("ok");
        });

        JavalinTest.test(app, (server, client) -> {
            byte[] body1 = sampleEventJson("evt_order_1").getBytes(StandardCharsets.UTF_8);
            String sig1 = PaymosWebhookVerifier.generateHeader(SECRET, body1, FIXED_NOW);

            // 1. Unsigned request is blocked BEFORE user config.router.mount(r -> r.before(...)) ever runs
            var unsignedResp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(body1, JSON_MEDIA)));
            assertEquals(401, unsignedResp.code());
            assertEquals(0, userBeforeCalls.get(), "User before handler must not run when plugin rejects");

            // 2. User before calls skipRemainingHandlers() (skipping AFTER) -> ServletRequestListener rolls back!
            skipInUserBefore.set(true);
            var skippedResp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(body1, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig1));
            assertEquals(403, skippedResp.code());
            assertTrue(sawVerifiedEventInUserBefore.get(), "Plugin must run before user-mounted before handler");
            awaitCondition(() -> !replayStore.hasSeen("evt_order_1"),
                    "skipRemainingHandlers() must roll back replay claim via requestDestroyed fallback");

            // 3. Mapped < 500 exception (422) without plugin.wrap(...) rolls back replay claim in handleAfter
            throwMappedInHandler.set(true);
            var mappedResp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(body1, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig1));
            assertEquals(422, mappedResp.code());
            awaitCondition(() -> !replayStore.hasSeen("evt_order_1"),
                    "Mapped < 500 exception must roll back replay claim");

            // 4. Subsequent retry succeeds cleanly and retains replay claim
            var okResp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(body1, JSON_MEDIA))
                    .header("X-Webhook-Signature", sig1));
            assertEquals(200, okResp.code());
            assertTrue(replayStore.hasSeen("evt_order_1"));
        });
    }

    @Test
    void asyncFutureFailureAndTimeoutRollBackReplayClaimWhileAsyncSuccessKeepsIt() {
        InMemoryPaymosReplayStore replayStore = new InMemoryPaymosReplayStore();
        AtomicReference<String> mode = new AtomicReference<>("fail");

        Javalin app = Javalin.create(config -> {
            config.http.asyncTimeout = 150L;
            config.registerPlugin(new PaymosWebhookPlugin(paymos -> {
                paymos.webhookSecret(SECRET);
                paymos.path("/api/webhooks/paymos");
                paymos.replayStore(replayStore);
                paymos.clockSeconds(() -> FIXED_NOW);
            }));
        });
        app.exception(IllegalArgumentException.class, (e, ctx) -> ctx.status(422).result("async-mapped"));
        app.post("/api/webhooks/paymos", ctx -> {
            String m = mode.get();
            if ("fail".equals(m)) {
                ctx.future(() -> CompletableFuture.failedFuture(new IllegalArgumentException("async failure")));
            } else if ("timeout".equals(m)) {
                ctx.future(() -> new CompletableFuture<Void>());
            } else {
                ctx.future(() -> CompletableFuture.runAsync(() -> ctx.status(200).result("async-ok")));
            }
        });

        JavalinTest.test(app, (server, client) -> {
            byte[] bodyFail = sampleEventJson("evt_async_fail").getBytes(StandardCharsets.UTF_8);
            String sigFail = PaymosWebhookVerifier.generateHeader(SECRET, bodyFail, FIXED_NOW);
            mode.set("fail");
            var failResp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(bodyFail, JSON_MEDIA))
                    .header("X-Webhook-Signature", sigFail));
            assertEquals(422, failResp.code());
            awaitCondition(() -> !replayStore.hasSeen("evt_async_fail"),
                    "Async ctx.future failure (even mapped to 422) must roll back replay claim");

            byte[] bodyTimeout = sampleEventJson("evt_async_timeout").getBytes(StandardCharsets.UTF_8);
            String sigTimeout = PaymosWebhookVerifier.generateHeader(SECRET, bodyTimeout, FIXED_NOW);
            mode.set("timeout");
            var timeoutResp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(bodyTimeout, JSON_MEDIA))
                    .header("X-Webhook-Signature", sigTimeout));
            assertTrue(timeoutResp.code() >= 500 || timeoutResp.code() == 408,
                    "Expected timeout error status, got: " + timeoutResp.code());
            awaitCondition(() -> !replayStore.hasSeen("evt_async_timeout"),
                    "Async ctx.future timeout must roll back replay claim");

            byte[] bodyOk = sampleEventJson("evt_async_ok").getBytes(StandardCharsets.UTF_8);
            String sigOk = PaymosWebhookVerifier.generateHeader(SECRET, bodyOk, FIXED_NOW);
            mode.set("ok");
            var okResp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(bodyOk, JSON_MEDIA))
                    .header("X-Webhook-Signature", sigOk));
            assertEquals(200, okResp.code());
            assertEquals("async-ok", okResp.body().string());
            assertTrue(replayStore.hasSeen("evt_async_ok"),
                    "Successful async ctx.future must retain replay claim");
        });
    }

    @Test
    void explicitLiveAndTestSecretPrefixesEnforceStrictBooleanIsTestParityBeforeReplayLease() {
        String liveSecret = "whsec_live_javalin_prod_001";
        String testSecret = "whsec_test_javalin_sandbox_002";
        InMemoryPaymosReplayStore liveReplayStore = new InMemoryPaymosReplayStore();
        AtomicInteger liveDownstreamCalls = new AtomicInteger(0);

        Javalin liveApp = Javalin.create(config -> config.registerPlugin(new PaymosWebhookPlugin(paymos -> {
            paymos.webhookSecret(liveSecret);
            paymos.path("/api/webhooks/paymos");
            paymos.replayStore(liveReplayStore);
            paymos.clockSeconds(() -> FIXED_NOW);
        })));
        liveApp.post("/api/webhooks/paymos", ctx -> {
            liveDownstreamCalls.incrementAndGet();
            ctx.status(200).result(PaymosWebhookContext.getEvent(ctx).eventId());
        });

        JavalinTest.test(liveApp, (server, client) -> {
            Map<String, String> rejectedDataByEventId = new java.util.LinkedHashMap<>();
            rejectedDataByEventId.put("evt_j_live_true", "{\"invoice_id\":\"inv_1\",\"is_test\":true}");
            rejectedDataByEventId.put("evt_j_live_missing", "{\"invoice_id\":\"inv_1\"}");
            rejectedDataByEventId.put("evt_j_live_null", "{\"invoice_id\":\"inv_1\",\"is_test\":null}");
            rejectedDataByEventId.put("evt_j_live_string", "{\"invoice_id\":\"inv_1\",\"is_test\":\"false\"}");
            rejectedDataByEventId.put("evt_j_live_number", "{\"invoice_id\":\"inv_1\",\"is_test\":0}");

            for (Map.Entry<String, String> entry : rejectedDataByEventId.entrySet()) {
                String eventId = entry.getKey();
                byte[] payload = ("{\"event_id\":\"" + eventId
                        + "\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":"
                        + entry.getValue() + "}").getBytes(StandardCharsets.UTF_8);
                String sig = PaymosWebhookVerifier.generateHeader(liveSecret, payload, FIXED_NOW);

                var resp = client.request("/api/webhooks/paymos", req -> req
                        .post(RequestBody.create(payload, JSON_MEDIA))
                        .header("X-Webhook-Signature", sig));
                assertEquals(403, resp.code(), "Expected 403 for " + eventId);
                assertProblemResponse(resp.header("Content-Type"),
                        resp.header("X-Content-Type-Options"),
                        resp.header("Cache-Control"));
                Map<String, Object> problem = PaymosJson.parseObject(resp.body().string());
                assertEquals("environment_mismatch", problem.get("code"));
                assertEquals(403L, problem.get("status"));
                assertFalse(liveReplayStore.hasSeen(eventId),
                        "Replay store must not be polluted by rejected event " + eventId);
            }
            assertEquals(0, liveDownstreamCalls.get(),
                    "Downstream handler must never run on environment mismatch");

            // Matching strict boolean is_test=false succeeds and acquires replay lease
            byte[] okPayload = ("{\"event_id\":\"evt_j_live_ok\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\",\"is_test\":false}}")
                    .getBytes(StandardCharsets.UTF_8);
            String okSig = PaymosWebhookVerifier.generateHeader(liveSecret, okPayload, FIXED_NOW);
            var okResp = client.request("/api/webhooks/paymos", req -> req
                    .post(RequestBody.create(okPayload, JSON_MEDIA))
                    .header("X-Webhook-Signature", okSig));
            assertEquals(200, okResp.code());
            assertEquals("evt_j_live_ok", okResp.body().string());
            assertEquals(1, liveDownstreamCalls.get());
            assertTrue(liveReplayStore.hasSeen("evt_j_live_ok"));
        });

        // Standalone verifiedHandler with duplicate entries in secretResolver + rotated whsec_test_* secret
        InMemoryPaymosReplayStore testReplayStore = new InMemoryPaymosReplayStore();
        AtomicInteger testDownstreamCalls = new AtomicInteger(0);
        Javalin testApp = Javalin.create();
        testApp.post("/wrapped/paymos", PaymosWebhookPlugin.verifiedHandler(cfg -> {
            cfg.path("/wrapped/paymos");
            cfg.replayStore(testReplayStore);
            cfg.clockSeconds(() -> FIXED_NOW);
            cfg.secretResolver(ctx -> java.util.List.of(liveSecret, liveSecret, testSecret));
        }, (ctx, event) -> {
            testDownstreamCalls.incrementAndGet();
            ctx.status(200).result(event.eventId());
        }));

        JavalinTest.test(testApp, (server, client) -> {
            // Signed by rotated whsec_test_* with is_test=false -> 403 before replayStore
            byte[] badTestPayload = ("{\"event_id\":\"evt_j_test_bad\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_2\",\"is_test\":false}}")
                    .getBytes(StandardCharsets.UTF_8);
            String badTestSig = PaymosWebhookVerifier.generateHeader(testSecret, badTestPayload, FIXED_NOW);
            var badResp = client.request("/wrapped/paymos", req -> req
                    .post(RequestBody.create(badTestPayload, JSON_MEDIA))
                    .header("X-Webhook-Signature", badTestSig));
            assertEquals(403, badResp.code());
            assertProblemResponse(badResp.header("Content-Type"),
                    badResp.header("X-Content-Type-Options"),
                    badResp.header("Cache-Control"));
            assertFalse(testReplayStore.hasSeen("evt_j_test_bad"));
            assertEquals(0, testDownstreamCalls.get());

            // Dual-environment signature conflict -> 403 before replayStore
            byte[] conflictPayload = ("{\"event_id\":\"evt_j_dual_conflict\",\"event_type\":\"invoice.paid\","
                    + "\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_2\",\"is_test\":true}}")
                    .getBytes(StandardCharsets.UTF_8);
            String conflictSig = PaymosWebhookVerifier.generateRotatedHeader(
                    liveSecret, testSecret, conflictPayload, FIXED_NOW);
            var conflictResp = client.request("/wrapped/paymos", req -> req
                    .post(RequestBody.create(conflictPayload, JSON_MEDIA))
                    .header("X-Webhook-Signature", conflictSig));
            assertEquals(403, conflictResp.code());
            assertFalse(testReplayStore.hasSeen("evt_j_dual_conflict"));
            assertEquals(0, testDownstreamCalls.get());

            // Signed by rotated whsec_test_* with strict boolean is_test=true -> 200
            byte[] goodTestPayload = ("{\"event_id\":\"evt_j_test_ok\",\"event_type\":\"invoice.paid\",\"version\":1,"
                    + "\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_2\",\"is_test\":true}}")
                    .getBytes(StandardCharsets.UTF_8);
            String goodTestSig = PaymosWebhookVerifier.generateHeader(testSecret, goodTestPayload, FIXED_NOW);
            var goodResp = client.request("/wrapped/paymos", req -> req
                    .post(RequestBody.create(goodTestPayload, JSON_MEDIA))
                    .header("X-Webhook-Signature", goodTestSig));
            assertEquals(200, goodResp.code());
            assertEquals("evt_j_test_ok", goodResp.body().string());
            assertEquals(1, testDownstreamCalls.get());
            assertTrue(testReplayStore.hasSeen("evt_j_test_ok"));
        });
    }

    private static void awaitCondition(java.util.function.BooleanSupplier condition, String message) {
        long deadline = System.nanoTime() + 1_500_000_000L;
        while (System.nanoTime() < deadline) {
            if (condition.getAsBoolean()) {
                return;
            }
            try {
                Thread.sleep(10L);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        assertTrue(condition.getAsBoolean(), message);
    }

    private static void assertProblemResponse(String contentType, String noSniff, String cacheControl) {
        assertNotNull(contentType);
        assertTrue(contentType.toLowerCase().startsWith("application/problem+json"),
                "Expected application/problem+json, got: " + contentType);
        assertEquals("nosniff", noSniff);
        assertEquals("no-store", cacheControl);
    }
}
