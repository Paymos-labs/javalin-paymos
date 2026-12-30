package io.paymos.javalin;

import io.javalin.config.JavalinConfig;
import io.javalin.http.Context;
import io.javalin.http.Handler;
import io.javalin.http.HandlerType;
import io.javalin.http.servlet.JavalinServletContext;
import io.javalin.plugin.Plugin;
import io.javalin.plugin.PluginPriority;
import jakarta.servlet.AsyncContext;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletRequestEvent;
import jakarta.servlet.ServletRequestListener;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Official Javalin 6+ {@link Plugin} for fail-closed Paymos webhook verification.
 *
 * <p>Runs at {@link PluginPriority#EARLY} and mounts its {@code before} verifier during
 * {@link #onInitialize(JavalinConfig)} so it always executes ahead of user
 * {@code config.router.mount(r -> r.before(...))} handlers on configured webhook path(s) via
 * {@link PaymosPathMatcher}, enforcing:
 * <ol>
 *   <li>Anti-smuggling path canonicalization (decoded, dot-segment, trailing-slash, matrix, and
 *       percent-encoded path variants can never bypass verification).</li>
 *   <li>Strict HTTP {@code POST}-only enforcement (requiring both Javalin and servlet methods to be
 *       {@code POST} and rejecting {@code X-HTTP-Method-Override}; emits {@code 405 Method Not Allowed}
 *       with {@code Allow: POST}).</li>
 *   <li>Strict framing validation (rejecting oversized/duplicate/zero-padded/comma-list
 *       {@code Content-Length}, empty/invalid {@code Transfer-Encoding}, and {@code CL+TE}
 *       conflicts) and streaming {@code maxBodyBytes} enforcement ({@code 1 MiB} default,
 *       {@code 10 MiB} cap) directly on the servlet {@link InputStream} BEFORE buffering.</li>
 *   <li>Replayable base request wrapping via {@link JavalinServletContext#changeBaseRequest} so
 *       downstream handlers can read both {@link PaymosWebhookContext#getEvent(Context)} /
 *       {@link PaymosWebhookContext#getRawBody(Context)} and {@link Context#body()} /
 *       {@link Context#bodyAsBytes()}. Note: Javalin defaults {@code config.http.maxRequestSize} to
 *       {@code 1_000_000L}; set {@code config.http.maxRequestSize >= maxBodyBytes} if downstream
 *       handlers call {@code ctx.body()} on payloads up to the full {@code 1 MiB} webhook limit.</li>
 *   <li>Non-identity {@code Content-Encoding} rejection ({@code 415 Unsupported Media Type}).</li>
 *   <li>Rejection of legacy/typo signature header aliases and duplicate {@code X-Webhook-Signature}
 *       headers ({@code 400 Bad Request}).</li>
 *   <li>Zero secret-presence or timing oracle constant-time HMAC-SHA256 verification across all
 *       {@code (secret, v1)} pairs (primary + rotated {@code whsec_*}, dummy HMAC on missing or
 *       invalid secret).</li>
 *   <li>Strict UTF-8 / RFC 8259 JSON event envelope parsing and typed {@link PaymosWebhookContext}
 *       attribute attachment.</li>
 *   <li>Pluggable {@link PaymosReplayStore} deduplication with ownership-token-guarded rollback on
 *       downstream exceptions (including mapped {@code < 500} exceptions), HTTP {@code 5xx},
 *       skipped {@code AFTER} handlers, and async {@code ctx.future(...)} failures or timeouts.</li>
 *   <li>Strict RFC 9457 {@link PaymosProblemDetails} responses on all rejections.</li>
 * </ol>
 */
public final class PaymosWebhookPlugin extends Plugin<PaymosPluginConfig> {

    /** Typed functional handler receiving both Javalin {@link Context} and verified {@link PaymosWebhookEvent}. */
    @FunctionalInterface
    public interface PaymosWebhookHandler {
        void handle(Context ctx, PaymosWebhookEvent event) throws Exception;
    }

    private static final PaymosProblemDetails PROBLEM_INVALID_PATH = PaymosProblemDetails.localError(
            400, "invalid_request_path", "Bad Request",
            "Webhook request path contains disallowed traversal or encoding.");
    private static final PaymosProblemDetails PROBLEM_METHOD_NOT_ALLOWED = PaymosProblemDetails.localError(
            405, "method_not_allowed", "Method Not Allowed",
            "Webhook endpoint requires HTTP POST.");
    private static final PaymosProblemDetails PROBLEM_INVALID_CONTENT_LENGTH = PaymosProblemDetails.localError(
            400, "invalid_content_length", "Bad Request",
            "Webhook Content-Length header is invalid or conflicting.");
    private static final PaymosProblemDetails PROBLEM_INVALID_TRANSFER_ENCODING = PaymosProblemDetails.localError(
            400, "invalid_transfer_encoding", "Bad Request",
            "Webhook Transfer-Encoding header is invalid.");
    private static final PaymosProblemDetails PROBLEM_PAYLOAD_TOO_LARGE = PaymosProblemDetails.localError(
            413, "payload_too_large", "Payload Too Large",
            "Webhook payload exceeds maximum allowed size.");
    private static final PaymosProblemDetails PROBLEM_UNSUPPORTED_MEDIA_TYPE = PaymosProblemDetails.localError(
            415, "unsupported_media_type", "Unsupported Media Type",
            "Webhook payload must not use non-identity Content-Encoding.");
    private static final PaymosProblemDetails PROBLEM_FORBIDDEN_ALIAS = PaymosProblemDetails.localError(
            400, "unsupported_signature_header", "Bad Request",
            "Legacy or aliased webhook signature header rejected; send X-Webhook-Signature only.");
    private static final PaymosProblemDetails PROBLEM_DUPLICATE_SIGNATURE = PaymosProblemDetails.localError(
            400, "duplicate_signature_header", "Bad Request",
            "Duplicate X-Webhook-Signature headers are not allowed.");
    private static final PaymosProblemDetails PROBLEM_INVALID_HEADER = PaymosProblemDetails.localError(
            400, "invalid_header", "Bad Request",
            "Webhook HTTP header syntax is invalid.");
    private static final PaymosProblemDetails PROBLEM_CLIENT_DISCONNECTED = PaymosProblemDetails.localError(
            400, "client_disconnected", "Bad Request",
            "Client disconnected before completing webhook request.");
    private static final PaymosProblemDetails PROBLEM_UNAUTHORIZED = PaymosProblemDetails.localError(
            401, "invalid_signature", "Unauthorized",
            "Webhook signature verification failed.");
    private static final PaymosProblemDetails PROBLEM_INVALID_PAYLOAD = PaymosProblemDetails.localError(
            400, "invalid_payload", "Bad Request",
            "Webhook payload is malformed.");
    private static final PaymosProblemDetails PROBLEM_ENVIRONMENT_MISMATCH =
            PaymosProblemDetails.environmentMismatch();
    private static final PaymosProblemDetails PROBLEM_DUPLICATE_EVENT = PaymosProblemDetails.localError(
            409, "duplicate_event", "Conflict",
            "Webhook event has already been processed.");
    private static final PaymosProblemDetails PROBLEM_REPLAY_STORE_UNAVAILABLE = PaymosProblemDetails.localError(
            503, "replay_store_unavailable", "Service Unavailable",
            "Webhook replay protection store is temporarily unavailable.");

    private static final Map<String, String> ALLOW_POST_HEADER = Map.of("Allow", "POST");

    private volatile PaymosPathMatcher pathMatcher;
    private volatile boolean lifecycleInstalled;

    /** Creates a {@link PaymosWebhookPlugin} configured by the supplied consumer lambda. */
    public PaymosWebhookPlugin(Consumer<PaymosPluginConfig> userConfig) {
        super(userConfig, new PaymosPluginConfig());
    }

    /** Creates a {@link PaymosWebhookPlugin} with default configuration (fails closed until secret is configured). */
    public PaymosWebhookPlugin() {
        this(cfg -> { });
    }

    @Override
    public PluginPriority priority() {
        return PluginPriority.EARLY;
    }

    @Override
    public void onInitialize(JavalinConfig config) {
        pluginConfig.validateStructural();
        this.pathMatcher = new PaymosPathMatcher(pluginConfig.webhookPaths());
        this.lifecycleInstalled = true;
        config.router.mount(router -> router.before(this::handleBefore));
        config.jetty.modifyServletContextHandler(sch -> sch.addEventListener(new WebhookRequestCleanupListener()));
    }

    @Override
    public void onStart(JavalinConfig config) {
        if (this.pathMatcher == null) {
            pluginConfig.validateStructural();
            this.pathMatcher = new PaymosPathMatcher(pluginConfig.webhookPaths());
        }
        config.router.mount(router -> router.after(this::handleAfter));
    }

    /**
     * Wraps a Javalin {@link Handler} with Paymos webhook verification and guaranteed replay-store
     * rollback on ANY uncaught downstream exception or HTTP {@code 5xx} status.
     */
    public Handler wrap(Handler downstream) {
        Objects.requireNonNull(downstream, "downstream");
        return ctx -> {
            if (PaymosWebhookContext.findEvent(ctx).isEmpty()) {
                if (PaymosPathMatcher.hasPathSmuggling(ctx)) {
                    abortWithProblem(ctx, PROBLEM_INVALID_PATH, Map.of());
                    return;
                }
                if (!verifyAndAttach(ctx)) {
                    return;
                }
            }
            boolean completedNormally = false;
            try {
                downstream.handle(ctx);
                completedNormally = true;
            } finally {
                if (!completedNormally || isFailedContext(ctx)) {
                    rollbackReplayIfAcquired(ctx);
                }
            }
        };
    }

    /**
     * Wraps a typed {@link PaymosWebhookHandler} receiving {@code (ctx, event)} with webhook
     * verification and guaranteed replay-store rollback on ANY uncaught exception or HTTP {@code 5xx}.
     */
    public Handler wrap(PaymosWebhookHandler downstream) {
        Objects.requireNonNull(downstream, "downstream");
        return wrap((Handler) ctx -> downstream.handle(ctx, PaymosWebhookContext.getEvent(ctx)));
    }

    /**
     * Convenience factory creating a standalone verified Javalin {@link Handler} without registering
     * a global plugin instance.
     */
    public static Handler verifiedHandler(
            Consumer<PaymosPluginConfig> userConfig,
            PaymosWebhookHandler downstream
    ) {
        Objects.requireNonNull(userConfig, "userConfig");
        Objects.requireNonNull(downstream, "downstream");
        PaymosWebhookPlugin plugin = new PaymosWebhookPlugin(userConfig);
        plugin.pluginConfig.validateStructural();
        plugin.pathMatcher = new PaymosPathMatcher(plugin.pluginConfig.webhookPaths());
        return plugin.wrap(downstream);
    }

    private void handleBefore(Context ctx) {
        PaymosPathMatcher matcher = this.pathMatcher;
        if (matcher == null) {
            return;
        }
        PaymosPathMatcher.MatchResult match = matcher.match(ctx);
        if (!match.matched()) {
            return;
        }
        if (match.smugglingDetected()) {
            abortWithProblem(ctx, PROBLEM_INVALID_PATH, Map.of());
            return;
        }
        verifyAndAttach(ctx);
    }

    private void handleAfter(Context ctx) {
        Object attr = ctx.attribute(PaymosWebhookContext.ATTR_REPLAY_GUARD);
        if (!(attr instanceof ReplayGuard guard)) {
            return;
        }
        if (isFailedContext(ctx)) {
            guard.releaseOnce();
        } else {
            guard.markCommitted();
        }
    }

    private boolean verifyAndAttach(Context ctx) {
        // 1. Enforce strict HTTP POST only (rejecting X-HTTP-Method-Override bypasses) -> 405 + Allow: POST.
        HttpServletRequest req = ctx.req();
        if (ctx.method() != HandlerType.POST
                || req == null
                || !"POST".equals(req.getMethod())
                || hasMethodOverrideHeader(req)) {
            abortWithProblem(ctx, PROBLEM_METHOD_NOT_ALLOWED, ALLOW_POST_HEADER);
            return false;
        }

        // 2. Inspect raw headers (framing, Content-Length, Transfer-Encoding, Content-Encoding, aliases, duplicates).
        int maxBodyBytes = pluginConfig.maxBodyBytes();
        List<Map.Entry<String, String>> rawHeaders = extractRawHeaders(ctx);
        PaymosWebhookVerifier.HeaderInspection inspection =
                PaymosWebhookVerifier.inspectHttpHeaders(rawHeaders, maxBodyBytes);
        if (!inspection.valid()) {
            abortWithProblem(ctx, mapHeaderFailure(inspection.failureReason()), Map.of());
            return false;
        }

        // 3. Stream request body with hard maxBodyBytes cap BEFORE buffering, then install replayable body wrapper.
        byte[] rawBytes;
        try {
            rawBytes = readBodyLimited(req, maxBodyBytes, inspection.declaredContentLength());
        } catch (PayloadTooLargeSignal ex) {
            abortWithProblem(ctx, PROBLEM_PAYLOAD_TOO_LARGE, Map.of());
            return false;
        } catch (ContentLengthMismatchSignal ex) {
            abortWithProblem(ctx, PROBLEM_INVALID_PAYLOAD, Map.of());
            return false;
        } catch (IOException ex) {
            abortWithProblem(ctx, PROBLEM_CLIENT_DISCONNECTED, Map.of());
            return false;
        }
        ReplayableBodyHttpServletRequest replayableReq = null;
        if (ctx instanceof JavalinServletContext jsc) {
            replayableReq = new ReplayableBodyHttpServletRequest(req, rawBytes);
            jsc.changeBaseRequest(replayableReq);
        }

        // 4. Resolve secrets and run constant-time verification (zero secret-presence or timing oracle).
        List<String> secrets = resolveSecrets(ctx);
        long nowSeconds = pluginConfig.clockSeconds().getAsLong();
        PaymosWebhookVerifier.MatchedVerificationResult matchedVerification =
                PaymosWebhookVerifier.verifyWithMatchedSecret(
                        secrets,
                        inspection.signatureHeader(),
                        rawBytes,
                        nowSeconds,
                        pluginConfig.toleranceSeconds(),
                        maxBodyBytes);
        PaymosWebhookVerifier.VerificationResult verification = matchedVerification.result();

        if (!verification.valid()) {
            if (verification.reason() == PaymosWebhookVerifier.FailureReason.PAYLOAD_TOO_LARGE) {
                abortWithProblem(ctx, PROBLEM_PAYLOAD_TOO_LARGE, Map.of());
            } else {
                abortWithProblem(ctx, PROBLEM_UNAUTHORIZED, Map.of());
            }
            return false;
        }

        // 5. Require valid canonical Paymos webhook event JSON envelope.
        PaymosWebhookEvent event = verification.event();
        if (event == null || (pluginConfig.requireKnownEventType()
                && !PaymosCatalog.isWebhookEventType(event.eventType()))) {
            abortWithProblem(ctx, PROBLEM_INVALID_PAYLOAD, Map.of());
            return false;
        }

        // 5b. Enforce explicit whsec_live_/whsec_test_ environment parity strictly before replay-lease acquisition.
        if (matchedVerification.environmentConflict()) {
            abortWithProblem(ctx, PROBLEM_ENVIRONMENT_MISMATCH, Map.of());
            return false;
        }
        Boolean expectedIsTest = matchedVerification.matchedSecretIsTest();
        if (expectedIsTest != null) {
            Object rawIsTest = event.data().get("is_test");
            if (!(rawIsTest instanceof Boolean actualIsTest)
                    || actualIsTest.booleanValue() != expectedIsTest.booleanValue()) {
                abortWithProblem(ctx, PROBLEM_ENVIRONMENT_MISMATCH, Map.of());
                return false;
            }
        }

        // 6. Ownership-token-guarded replay store acquisition (with rollback handle for failures/exceptions/async).
        PaymosReplayStore store = pluginConfig.replayStore();
        String acquiredOwnerToken = null;
        boolean isDuplicate = false;
        if (store != null) {
            Optional<String> lease;
            try {
                lease = store.tryAcquireLease(event.eventId());
            } catch (RuntimeException ex) {
                abortWithProblem(ctx, PROBLEM_REPLAY_STORE_UNAVAILABLE, Map.of());
                return false;
            }
            if (lease.isPresent()) {
                acquiredOwnerToken = lease.get();
            } else {
                isDuplicate = true;
                if (pluginConfig.rejectDuplicates()) {
                    abortWithProblem(ctx, PROBLEM_DUPLICATE_EVENT, Map.of());
                    return false;
                }
                event = event.withDuplicate(true);
            }
        }

        // 7. Attach typed attributes and replay guard to Javalin Context (and servlet request).
        ctx.attribute(PaymosWebhookContext.ATTR_EVENT, event);
        ctx.attribute(PaymosWebhookContext.ATTR_RAW_BODY, rawBytes);
        ctx.attribute(PaymosWebhookContext.ATTR_VERIFICATION, verification);
        ctx.attribute(PaymosWebhookContext.ATTR_DUPLICATE, isDuplicate);
        if (acquiredOwnerToken != null && store != null) {
            ReplayGuard guard = new ReplayGuard(store, event.eventId(), acquiredOwnerToken, ctx, lifecycleInstalled);
            ctx.attribute(PaymosWebhookContext.ATTR_REPLAY_GUARD, guard);
            if (replayableReq != null) {
                replayableReq.attachReplayGuard(guard);
            }
        }
        return true;
    }

    private static boolean hasMethodOverrideHeader(HttpServletRequest req) {
        if (req.getHeader("X-HTTP-Method-Override") != null) {
            return true;
        }
        Enumeration<String> names = req.getHeaderNames();
        if (names != null) {
            while (names.hasMoreElements()) {
                String name = names.nextElement();
                if ("x-http-method-override".equalsIgnoreCase(name)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isFailedContext(Context ctx) {
        if (ctx == null) {
            return false;
        }
        if (ctx.statusCode() >= 500) {
            return true;
        }
        return ctx instanceof JavalinServletContext jsc && jsc.getExceptionOccurred();
    }

    private List<String> resolveSecrets(Context ctx) {
        var resolver = pluginConfig.secretResolver();
        if (resolver != null) {
            try {
                List<String> resolved = resolver.apply(ctx);
                return resolved == null ? List.of() : resolved;
            } catch (RuntimeException ex) {
                // Fail closed with dummy HMAC + uniform 401 (zero secret-presence oracle).
                return List.of();
            }
        }
        String primary = pluginConfig.webhookSecret();
        String previous = pluginConfig.previousWebhookSecret();
        if (primary == null) {
            return List.of();
        }
        if (previous == null) {
            return List.of(primary);
        }
        return Arrays.asList(primary, previous);
    }

    private static List<Map.Entry<String, String>> extractRawHeaders(Context ctx) {
        List<Map.Entry<String, String>> out = new ArrayList<>();
        HttpServletRequest req = ctx.req();
        if (req == null) {
            return out;
        }
        Enumeration<String> names = req.getHeaderNames();
        if (names == null) {
            return out;
        }
        while (names.hasMoreElements()) {
            String name = names.nextElement();
            Enumeration<String> values = req.getHeaders(name);
            if (values == null) {
                continue;
            }
            while (values.hasMoreElements()) {
                out.add(new AbstractMap.SimpleImmutableEntry<>(name, values.nextElement()));
            }
        }
        return out;
    }

    /**
     * Reads raw bytes incrementally from {@link HttpServletRequest#getInputStream()} enforcing
     * {@code maxBodyBytes} BEFORE buffering (never allocating or reading past {@code maxBodyBytes + 1}).
     */
    static byte[] readBodyLimited(
            HttpServletRequest req,
            int maxBodyBytes,
            Long declaredContentLength
    ) throws IOException {
        if (req == null) {
            return new byte[0];
        }
        return readStreamLimited(req.getInputStream(), maxBodyBytes, declaredContentLength);
    }

    static byte[] readStreamLimited(
            InputStream in,
            int maxBodyBytes,
            Long declaredContentLength
    ) throws IOException {
        if (declaredContentLength != null && declaredContentLength > (long) maxBodyBytes) {
            throw new PayloadTooLargeSignal();
        }
        if (in == null) {
            if (declaredContentLength != null && declaredContentLength > 0L) {
                throw new ContentLengthMismatchSignal();
            }
            return new byte[0];
        }
        int initialCap = declaredContentLength != null
                ? (int) Math.min(declaredContentLength, 8192L)
                : 4096;
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(initialCap, 64));
        byte[] chunk = new byte[8192];
        int totalRead = 0;
        while (true) {
            int remainingPlusOne = (maxBodyBytes - totalRead) + 1;
            int toRead = Math.min(chunk.length, remainingPlusOne);
            int n = in.read(chunk, 0, toRead);
            if (n < 0) {
                break;
            }
            if (n == 0) {
                continue;
            }
            if (totalRead + n > maxBodyBytes) {
                throw new PayloadTooLargeSignal();
            }
            out.write(chunk, 0, n);
            totalRead += n;
        }
        byte[] bytes = out.toByteArray();
        if (declaredContentLength != null && (long) bytes.length != declaredContentLength) {
            throw new ContentLengthMismatchSignal();
        }
        return bytes;
    }

    private static PaymosProblemDetails mapHeaderFailure(PaymosWebhookVerifier.FailureReason reason) {
        if (reason == null) {
            return PROBLEM_INVALID_HEADER;
        }
        return switch (reason) {
            case PAYLOAD_TOO_LARGE -> PROBLEM_PAYLOAD_TOO_LARGE;
            case UNSUPPORTED_CONTENT_ENCODING -> PROBLEM_UNSUPPORTED_MEDIA_TYPE;
            case FORBIDDEN_HEADER_ALIAS -> PROBLEM_FORBIDDEN_ALIAS;
            case DUPLICATE_SIGNATURE_HEADER -> PROBLEM_DUPLICATE_SIGNATURE;
            case INVALID_CONTENT_LENGTH, DUPLICATE_CONTENT_LENGTH -> PROBLEM_INVALID_CONTENT_LENGTH;
            case INVALID_TRANSFER_ENCODING -> PROBLEM_INVALID_TRANSFER_ENCODING;
            default -> PROBLEM_INVALID_HEADER;
        };
    }

    private static void abortWithProblem(Context ctx, PaymosProblemDetails problem, Map<String, String> extraHeaders) {
        problem.writeTo(ctx, extraHeaders);
        ctx.skipRemainingHandlers();
    }

    private static void rollbackReplayIfAcquired(Context ctx) {
        Object attr = ctx.attribute(PaymosWebhookContext.ATTR_REPLAY_GUARD);
        if (attr instanceof ReplayGuard guard) {
            guard.releaseOnce();
        }
    }

    private static final class WebhookRequestCleanupListener implements ServletRequestListener {
        @Override
        public void requestDestroyed(ServletRequestEvent sre) {
            ServletRequest req = sre == null ? null : sre.getServletRequest();
            if (req == null) {
                return;
            }
            Object attr = req.getAttribute(PaymosWebhookContext.ATTR_REPLAY_GUARD);
            if (attr instanceof ReplayGuard guard) {
                guard.onRequestDestroyed(req);
            }
        }
    }

    private static final class ReplayableBodyHttpServletRequest extends HttpServletRequestWrapper {
        private final byte[] rawBytes;
        private volatile ReplayGuard replayGuard;

        ReplayableBodyHttpServletRequest(HttpServletRequest delegate, byte[] rawBytes) {
            super(delegate);
            this.rawBytes = rawBytes;
        }

        void attachReplayGuard(ReplayGuard guard) {
            this.replayGuard = guard;
        }

        @Override
        public int getContentLength() {
            return rawBytes.length;
        }

        @Override
        public long getContentLengthLong() {
            return rawBytes.length;
        }

        @Override
        public ServletInputStream getInputStream() {
            return new ByteArrayServletInputStream(rawBytes);
        }

        @Override
        public BufferedReader getReader() {
            return new BufferedReader(new InputStreamReader(new ByteArrayInputStream(rawBytes), StandardCharsets.UTF_8));
        }

        @Override
        public AsyncContext startAsync() throws IllegalStateException {
            AsyncContext ac = super.startAsync();
            attachAsyncListener(ac);
            return ac;
        }

        @Override
        public AsyncContext startAsync(ServletRequest servletRequest, ServletResponse servletResponse)
                throws IllegalStateException {
            AsyncContext ac = super.startAsync(servletRequest, servletResponse);
            attachAsyncListener(ac);
            return ac;
        }

        private void attachAsyncListener(AsyncContext ac) {
            ReplayGuard guard = this.replayGuard;
            if (guard == null) {
                Object attr = super.getAttribute(PaymosWebhookContext.ATTR_REPLAY_GUARD);
                if (attr instanceof ReplayGuard found) {
                    guard = found;
                }
            }
            if (guard != null) {
                guard.attachToAsyncContext(ac);
            }
        }
    }

    private static final class ByteArrayServletInputStream extends ServletInputStream {
        private final ByteArrayInputStream delegate;

        ByteArrayServletInputStream(byte[] rawBytes) {
            this.delegate = new ByteArrayInputStream(rawBytes);
        }

        @Override
        public boolean isFinished() {
            return delegate.available() == 0;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(ReadListener readListener) {
            throw new UnsupportedOperationException("Async ReadListener is not supported on buffered webhook body.");
        }

        @Override
        public int read() {
            return delegate.read();
        }

        @Override
        public int read(byte[] b, int off, int len) {
            return delegate.read(b, off, len);
        }

        @Override
        public int available() {
            return delegate.available();
        }

        @Override
        public void close() throws IOException {
            delegate.close();
        }
    }

    private static final class ReplayGuard {
        private final PaymosReplayStore store;
        private final String eventId;
        private final String ownerToken;
        private final Context ctx;
        private final boolean lifecycleManaged;
        private final AtomicBoolean committed = new AtomicBoolean(false);
        private final AtomicBoolean released = new AtomicBoolean(false);
        private final AtomicBoolean asyncActive = new AtomicBoolean(false);
        private final AtomicBoolean asyncListenerAttached = new AtomicBoolean(false);

        ReplayGuard(
                PaymosReplayStore store,
                String eventId,
                String ownerToken,
                Context ctx,
                boolean lifecycleManaged
        ) {
            this.store = store;
            this.eventId = eventId;
            this.ownerToken = ownerToken;
            this.ctx = ctx;
            this.lifecycleManaged = lifecycleManaged;
        }

        void markCommitted() {
            committed.set(true);
        }

        void attachToAsyncContext(AsyncContext ac) {
            if (ac == null) {
                return;
            }
            asyncActive.set(true);
            if (asyncListenerAttached.compareAndSet(false, true)) {
                ac.addListener(new AsyncListener() {
                    @Override
                    public void onComplete(AsyncEvent event) {
                        onAsyncComplete();
                    }

                    @Override
                    public void onTimeout(AsyncEvent event) {
                        releaseOnce();
                    }

                    @Override
                    public void onError(AsyncEvent event) {
                        releaseOnce();
                    }

                    @Override
                    public void onStartAsync(AsyncEvent event) {
                        asyncActive.set(true);
                        AsyncContext next = event.getAsyncContext();
                        if (next != null) {
                            next.addListener(this);
                        }
                    }
                });
            }
        }

        void onAsyncComplete() {
            asyncActive.set(false);
            if (isFailedContext(ctx) || (lifecycleManaged && !committed.get())) {
                releaseOnce();
            }
        }

        void onRequestDestroyed(ServletRequest req) {
            if (asyncActive.get() || (req != null && req.isAsyncStarted())) {
                return;
            }
            if (isFailedContext(ctx) || (lifecycleManaged && !committed.get())) {
                releaseOnce();
            }
        }

        void releaseOnce() {
            if (released.compareAndSet(false, true)) {
                try {
                    store.release(eventId, ownerToken);
                } catch (RuntimeException ignored) {
                    // Never mask downstream exception or response on transient rollback cleanup error.
                }
            }
        }
    }

    static final class PayloadTooLargeSignal extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    static final class ContentLengthMismatchSignal extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }
}
