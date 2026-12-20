package io.paymos.javalin;

import io.javalin.http.Context;
import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Fail-closed anti-smuggling path canonicalizer and webhook route matcher for Javalin 6.
 *
 * <p>Matches decoded, dot-segment, trailing-slash, matrix-parameter, multi-slash, backslash, and
 * percent-encoded path variants across {@code ctx.path()}, {@code req.getRequestURI()}, and
 * {@code req.getServletPath() + req.getPathInfo()} (with and without {@code req.getContextPath()})
 * so paths such as {@code /%61pi/webhooks/paymos}, {@code /x/../api/webhooks/paymos}, or
 * {@code /api/webhooks/paymos;v=1} can NEVER bypass Paymos webhook verification.
 */
public final class PaymosPathMatcher {

    private static final Pattern MULTI_SLASH_PATTERN = Pattern.compile("/+");
    private static final Pattern ENCODED_SMUGGLE_PATTERN =
            Pattern.compile("(?i)%(?:2e|2f|3b|5c|00|0a|0d|3f|23|0[0-9a-f]|1[0-9a-f]|7f)");

    private final Set<String> normalizedTargets;

    /** Result of matching an incoming HTTP request path against protected webhook routes. */
    public record MatchResult(boolean matched, boolean smugglingDetected) {
    }

    /** Creates a matcher for one or more canonical webhook paths (e.g. {@code /api/webhooks/paymos}). */
    public PaymosPathMatcher(Collection<String> configuredPaths) {
        if (configuredPaths == null || configuredPaths.isEmpty()) {
            throw new IllegalArgumentException("At least one webhook path must be configured.");
        }
        Set<String> targets = new LinkedHashSet<>();
        for (String p : configuredPaths) {
            targets.add(normalizeConfiguredPath(p));
        }
        this.normalizedTargets = Set.copyOf(targets);
    }

    /** Returns the immutable normalized protected webhook paths. */
    public Set<String> normalizedTargets() {
        return normalizedTargets;
    }

    /** Validates and normalizes a configured webhook path (literal static ASCII paths only). */
    public static String normalizeConfiguredPath(String path) {
        if (path == null || !path.startsWith("/")
                || PaymosRedactor.containsWhitespaceOrControl(path)
                || PaymosRedactor.containsUnpairedSurrogate(path)
                || !isAsciiOnly(path)) {
            throw new IllegalArgumentException(
                    "Each webhook path must start with '/' and contain only non-whitespace ASCII characters without controls.");
        }
        if (path.indexOf('{') >= 0 || path.indexOf('}') >= 0
                || path.indexOf('<') >= 0 || path.indexOf('>') >= 0
                || path.indexOf('*') >= 0) {
            throw new IllegalArgumentException(
                    "Configured webhook paths must be literal static paths without parameterized or wildcard tokens ('{', '}', '<', '>', '*'); use plugin.wrap(...) for parameterized routes.");
        }
        if (PaymosCheckoutUrlValidator.containsDisallowedUriDelimiter(path)
                || path.indexOf('?') >= 0 || path.indexOf('#') >= 0 || path.indexOf(';') >= 0
                || path.indexOf('\\') >= 0 || path.indexOf('%') >= 0 || path.contains("//")) {
            throw new IllegalArgumentException(
                    "Configured webhook paths must not contain disallowed URI delimiters, '?', '#', ';', '\\\\', '%', or '//'.");
        }
        for (String seg : path.split("/", -1)) {
            if (".".equals(seg) || "..".equals(seg)) {
                throw new IllegalArgumentException("Configured webhook paths must not contain '.' or '..' segments.");
            }
        }
        return stripTrailingSlashes(path).toLowerCase(Locale.ROOT);
    }

    /** Matches a live Javalin {@link Context} across all raw and servlet path representations. */
    public MatchResult match(Context ctx) {
        HttpServletRequest req = ctx.req();
        String contextPath = req != null ? req.getContextPath() : "";
        List<String> candidates = collectCandidates(ctx, req);
        return matchRaw(contextPath, candidates);
    }

    /** Checks whether a standalone route-wrapped Javalin {@link Context} exhibits path smuggling. */
    public static boolean hasPathSmuggling(Context ctx) {
        HttpServletRequest req = ctx.req();
        String contextPath = normalizeContextPath(req != null ? req.getContextPath() : "");
        List<String> candidates = collectCandidates(ctx, req);
        return hasPathSmugglingRaw(contextPath, candidates);
    }

    /** Matches raw candidate path strings (plus optional servlet {@code contextPath}) against configured paths. */
    public MatchResult matchRaw(String rawContextPath, List<String> candidates) {
        String normalizedRoot = normalizeContextPath(rawContextPath);
        Set<String> rootTargets;
        if (normalizedRoot.isEmpty()) {
            rootTargets = normalizedTargets;
        } else {
            Set<String> expanded = new LinkedHashSet<>(normalizedTargets);
            String rootLower = normalizedRoot.toLowerCase(Locale.ROOT);
            for (String t : normalizedTargets) {
                expanded.add("/".equals(t) ? rootLower : rootLower + t);
            }
            rootTargets = expanded;
        }

        boolean matched = false;
        boolean attackDetected = false;

        List<String> cleanCandidates = new ArrayList<>();
        if (candidates != null) {
            for (String c : candidates) {
                if (c != null && !c.isEmpty() && !cleanCandidates.contains(c)) {
                    cleanCandidates.add(c);
                }
            }
        }

        for (String cand : cleanCandidates) {
            MatchResult directRes = evaluateCandidateWithRoot(cand, normalizedRoot);
            if (directRes.matched()) {
                matched = true;
                attackDetected |= directRes.smugglingDetected();
                if (!isAsciiOnly(cand) || PaymosRedactor.containsControlChar(cand)) {
                    attackDetected = true;
                }
            }

            PaymosCheckoutUrlValidator.MultiPassResult mp;
            try {
                mp = PaymosCheckoutUrlValidator.inspectMultiPassPercentStrict(cand);
            } catch (IllegalArgumentException ex) {
                if (matched || rawPathCouldTargetProtected(cand, rootTargets)
                        || bestEffortMatchesProtected(cand, normalizedRoot)) {
                    return new MatchResult(true, true);
                }
                continue;
            }
            if (mp.exceededMaxPasses()) {
                if (matched || rawPathCouldTargetProtected(cand, rootTargets)
                        || bestEffortMatchesProtected(cand, normalizedRoot)) {
                    return new MatchResult(true, true);
                }
                continue;
            }
            List<String> passes = mp.passes();
            for (int idx = 1; idx < passes.size(); idx++) {
                String decoded = passes.get(idx);
                MatchResult decRes = evaluateCandidateWithRoot(decoded, normalizedRoot);
                if (decRes.matched()) {
                    matched = true;
                    attackDetected = true;
                }
            }
        }

        if (matched) {
            for (String cand : cleanCandidates) {
                if (hasSmugglingSyntax(cand)) {
                    attackDetected = true;
                }
            }
            if (!attackDetected && cleanCandidates.size() > 1) {
                String first = cleanCandidates.get(0);
                for (int i = 1; i < cleanCandidates.size(); i++) {
                    if (!pathsAgree(first, cleanCandidates.get(i), normalizedRoot)) {
                        attackDetected = true;
                        break;
                    }
                }
            }
        }
        return new MatchResult(matched, attackDetected);
    }

    private boolean bestEffortMatchesProtected(String cand, String normalizedRoot) {
        PaymosCheckoutUrlValidator.MultiPassResult bestEffort =
                PaymosCheckoutUrlValidator.inspectMultiPassBestEffort(cand);
        for (String pass : bestEffort.passes()) {
            if (evaluateCandidateWithRoot(pass, normalizedRoot).matched()) {
                return true;
            }
        }
        if (bestEffort.exceededMaxPasses() && !bestEffort.passes().isEmpty()) {
            String collapsed = collapseNestedPercent25(bestEffort.passes().get(bestEffort.passes().size() - 1));
            PaymosCheckoutUrlValidator.MultiPassResult afterCollapse =
                    PaymosCheckoutUrlValidator.inspectMultiPassBestEffort(collapsed);
            for (String pass : afterCollapse.passes()) {
                if (evaluateCandidateWithRoot(pass, normalizedRoot).matched()) {
                    return true;
                }
            }
        }
        return false;
    }

    private static String collapseNestedPercent25(String value) {
        int len = value.length();
        StringBuilder out = new StringBuilder(len);
        int i = 0;
        while (i < len) {
            if (value.charAt(i) == '%' && i + 2 < len
                    && value.charAt(i + 1) == '2' && value.charAt(i + 2) == '5') {
                int j = i + 3;
                while (j + 1 < len && value.charAt(j) == '2' && value.charAt(j + 1) == '5') {
                    j += 2;
                }
                if (j + 1 < len
                        && PaymosCheckoutUrlValidator.hexDigit(value.charAt(j)) >= 0
                        && PaymosCheckoutUrlValidator.hexDigit(value.charAt(j + 1)) >= 0) {
                    out.append('%').append(value.charAt(j)).append(value.charAt(j + 1));
                    i = j + 2;
                    continue;
                }
            }
            out.append(value.charAt(i));
            i++;
        }
        return out.toString();
    }

    static boolean hasPathSmugglingRaw(String normalizedRoot, List<String> candidates) {
        List<String> nonEmpty = new ArrayList<>();
        if (candidates != null) {
            for (String c : candidates) {
                if (c != null && !c.isEmpty() && !nonEmpty.contains(c)) {
                    nonEmpty.add(c);
                }
            }
        }
        for (String cand : nonEmpty) {
            if (hasSmugglingSyntax(cand) || ENCODED_SMUGGLE_PATTERN.matcher(cand).find()) {
                return true;
            }
        }
        if (nonEmpty.size() > 1) {
            String first = nonEmpty.get(0);
            for (int i = 1; i < nonEmpty.size(); i++) {
                if (!pathsAgree(first, nonEmpty.get(i), normalizedRoot)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static List<String> collectCandidates(Context ctx, HttpServletRequest req) {
        List<String> candidates = new ArrayList<>(3);
        String ctxPath = ctx.path();
        if (ctxPath != null && !ctxPath.isEmpty()) {
            candidates.add(stripQuery(ctxPath));
        }
        if (req != null) {
            String reqUri = req.getRequestURI();
            if (reqUri != null && !reqUri.isEmpty()) {
                String stripped = stripQuery(reqUri);
                if (!candidates.contains(stripped)) {
                    candidates.add(stripped);
                }
            }
            String servletPath = req.getServletPath();
            String pathInfo = req.getPathInfo();
            String combined = (servletPath != null ? servletPath : "") + (pathInfo != null ? pathInfo : "");
            if (!combined.isEmpty() && !candidates.contains(combined)) {
                candidates.add(combined);
            }
        }
        return candidates;
    }

    private static String stripQuery(String uri) {
        int q = uri.indexOf('?');
        return q >= 0 ? uri.substring(0, q) : uri;
    }

    private MatchResult evaluateCandidateWithRoot(String candidate, String normalizedRoot) {
        MatchResult base = evaluatePathCandidate(candidate);
        boolean matched = base.matched();
        boolean attack = base.smugglingDetected();

        if (normalizedRoot.isEmpty()) {
            return new MatchResult(matched, attack);
        }

        String rootLower = normalizedRoot.toLowerCase(Locale.ROOT);
        String strippedExact = stripRootExact(candidate, normalizedRoot);
        if (strippedExact != null) {
            MatchResult r2 = evaluatePathCandidate(strippedExact);
            if (r2.matched()) {
                matched = true;
                attack |= r2.smugglingDetected();
            }
        }
        String strippedCi = stripRootCi(candidate, rootLower);
        if (strippedCi != null && !strippedCi.equals(strippedExact)) {
            MatchResult r3 = evaluatePathCandidate(strippedCi);
            if (r3.matched()) {
                matched = true;
                attack |= r3.smugglingDetected();
            }
        }

        String slashCand = candidate.replace('\\', '/');
        String noMatrix = stripSegmentMatrixParams(slashCand);
        String[] normForms = {
                normalizeDotPath(slashCand),
                normalizeDotPath(noMatrix),
                normalizeDotPath(stripSegmentMatrixParams(normalizeDotPath(slashCand))),
                stripTrailingSlashes(noMatrix).toLowerCase(Locale.ROOT)
        };
        for (String nf : normForms) {
            String strippedNf = stripRootCi(nf, rootLower);
            if (strippedNf != null) {
                MatchResult r4 = evaluatePathCandidate(strippedNf);
                if (r4.matched()) {
                    matched = true;
                    if (strippedExact == null || hasSmugglingSyntax(candidate)) {
                        attack = true;
                    }
                }
            }
        }
        return new MatchResult(matched, attack);
    }

    private MatchResult evaluatePathCandidate(String candidate) {
        if (candidate == null || candidate.isEmpty()) {
            return new MatchResult(false, false);
        }
        String direct = stripTrailingSlashes(candidate).toLowerCase(Locale.ROOT);
        boolean hasMatrix = candidate.indexOf(';') >= 0;
        boolean hasMultiSlash = candidate.contains("//");
        boolean hasBackslash = candidate.indexOf('\\') >= 0;
        String slashCand = candidate.replace('\\', '/');
        boolean hasDotSeg = hasDotSegment(slashCand);

        String noMatrix = stripSegmentMatrixParams(slashCand);
        String normBeforeMatrix = normalizeDotPath(slashCand);
        String normAfterMatrix = normalizeDotPath(noMatrix);
        String normMatrixAfterDot = normalizeDotPath(stripSegmentMatrixParams(normBeforeMatrix));
        String noMatrixDirect = stripTrailingSlashes(noMatrix).toLowerCase(Locale.ROOT);

        boolean anyMatch = normalizedTargets.contains(direct)
                || normalizedTargets.contains(normBeforeMatrix)
                || normalizedTargets.contains(noMatrixDirect)
                || normalizedTargets.contains(normAfterMatrix)
                || normalizedTargets.contains(normMatrixAfterDot);

        if (anyMatch) {
            boolean hadSmuggling = hasMatrix
                    || hasMultiSlash
                    || hasBackslash
                    || hasDotSeg
                    || !normalizedTargets.contains(direct);
            return new MatchResult(true, hadSmuggling);
        }
        return new MatchResult(false, false);
    }

    private static boolean rawPathCouldTargetProtected(String rawPath, Set<String> targets) {
        int pctIdx = rawPath.indexOf('%');
        String beforePct = (pctIdx >= 0 ? rawPath.substring(0, pctIdx) : rawPath).replace('\\', '/');
        String cleanedPrefix = stripSegmentMatrixParams(beforePct).toLowerCase(Locale.ROOT);
        String collapsedPrefix = MULTI_SLASH_PATTERN.matcher(cleanedPrefix).replaceAll("/");
        boolean endsWithSlash = collapsedPrefix.endsWith("/");
        String normedPrefix = collapsedPrefix.isEmpty() ? "/" : normalizePosixPath(collapsedPrefix);
        if (!normedPrefix.startsWith("/")) {
            normedPrefix = "/" + normedPrefix;
        }
        List<String> prefixSegs = splitNonEmptySegments(normedPrefix);
        String rawLower = rawPath.toLowerCase(Locale.ROOT);

        for (String target : targets) {
            if ("/".equals(target)) {
                return true;
            }
            List<String> targetSegs = splitNonEmptySegments(target);
            if (prefixSegs.isEmpty()) {
                for (String seg : targetSegs) {
                    if (rawLower.contains("/" + seg)) {
                        return true;
                    }
                }
                continue;
            }
            if (prefixSegs.size() > targetSegs.size()) {
                if (prefixSegs.subList(0, targetSegs.size()).equals(targetSegs)) {
                    return true;
                }
                continue;
            }
            int completeCount = endsWithSlash ? prefixSegs.size() : prefixSegs.size() - 1;
            boolean allMatch = true;
            for (int idx = 0; idx < completeCount; idx++) {
                if (!prefixSegs.get(idx).equals(targetSegs.get(idx))) {
                    allMatch = false;
                    break;
                }
            }
            if (allMatch) {
                if (endsWithSlash || targetSegs.get(completeCount).startsWith(prefixSegs.get(completeCount))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean pathsAgree(String pathA, String pathB, String normalizedRoot) {
        if (hasSmugglingSyntax(pathA) || hasSmugglingSyntax(pathB)) {
            return false;
        }
        String normA = stripTrailingSlashes(pathA).toLowerCase(Locale.ROOT);
        String normB = stripTrailingSlashes(pathB).toLowerCase(Locale.ROOT);
        if (normA.equals(normB)) {
            return true;
        }
        if (!normalizedRoot.isEmpty()) {
            String sA = stripRootExact(pathA, normalizedRoot);
            String sB = stripRootExact(pathB, normalizedRoot);
            String routeA = stripTrailingSlashes(sA != null ? sA : pathA).toLowerCase(Locale.ROOT);
            String routeB = stripTrailingSlashes(sB != null ? sB : pathB).toLowerCase(Locale.ROOT);
            return routeA.equals(routeB);
        }
        return false;
    }

    private static boolean hasSmugglingSyntax(String path) {
        if (!isAsciiOnly(path) || PaymosRedactor.containsControlChar(path)) {
            return true;
        }
        if (path.indexOf(';') >= 0 || path.contains("//") || path.indexOf('\\') >= 0
                || path.indexOf('%') >= 0 || path.indexOf('?') >= 0 || path.indexOf('#') >= 0) {
            return true;
        }
        return hasDotSegment(path);
    }

    private static boolean hasDotSegment(String path) {
        for (String seg : path.split("/", -1)) {
            if (".".equals(seg) || "..".equals(seg)) {
                return true;
            }
        }
        return false;
    }

    private static String stripSegmentMatrixParams(String path) {
        String[] segs = path.split("/", -1);
        StringBuilder sb = new StringBuilder(path.length());
        for (int i = 0; i < segs.length; i++) {
            if (i > 0) {
                sb.append('/');
            }
            String seg = segs[i];
            int semi = seg.indexOf(';');
            sb.append(semi >= 0 ? seg.substring(0, semi) : seg);
        }
        return sb.toString();
    }

    private static String normalizeDotPath(String path) {
        String slashNorm = path.replace('\\', '/');
        String collapsed = MULTI_SLASH_PATTERN.matcher(slashNorm.toLowerCase(Locale.ROOT)).replaceAll("/");
        String normed = normalizePosixPath(collapsed);
        if (!normed.startsWith("/")) {
            normed = "/" + normed;
        }
        return stripTrailingSlashes(normed);
    }

    private static String normalizePosixPath(String path) {
        boolean absolute = path.startsWith("/");
        Deque<String> stack = new ArrayDeque<>();
        for (String seg : path.split("/", -1)) {
            if (seg.isEmpty() || ".".equals(seg)) {
                continue;
            }
            if ("..".equals(seg)) {
                if (!stack.isEmpty() && !"..".equals(stack.peekLast())) {
                    stack.removeLast();
                } else if (!absolute) {
                    stack.addLast("..");
                }
            } else {
                stack.addLast(seg);
            }
        }
        if (stack.isEmpty()) {
            return absolute ? "/" : ".";
        }
        StringBuilder sb = new StringBuilder();
        if (absolute) {
            sb.append('/');
        }
        boolean first = true;
        for (String s : stack) {
            if (!first) {
                sb.append('/');
            }
            first = false;
            sb.append(s);
        }
        return sb.toString();
    }

    private static String normalizeContextPath(String rawRoot) {
        if (rawRoot == null || rawRoot.isEmpty()) {
            return "";
        }
        String stripped = rawRoot;
        while (stripped.endsWith("/")) {
            stripped = stripped.substring(0, stripped.length() - 1);
        }
        if (stripped.isEmpty()) {
            return "";
        }
        return stripped.startsWith("/") ? stripped : "/" + stripped;
    }

    private static String stripRootExact(String path, String normalizedRoot) {
        if (normalizedRoot.isEmpty()) {
            return null;
        }
        if (path.equals(normalizedRoot)) {
            return "/";
        }
        if (path.startsWith(normalizedRoot + "/")) {
            String rest = path.substring(normalizedRoot.length());
            return rest.isEmpty() ? "/" : rest;
        }
        return null;
    }

    private static String stripRootCi(String path, String normalizedRootLower) {
        if (normalizedRootLower.isEmpty()) {
            return null;
        }
        String lower = path.toLowerCase(Locale.ROOT);
        if (lower.equals(normalizedRootLower)) {
            return "/";
        }
        if (lower.startsWith(normalizedRootLower + "/")) {
            String rest = path.substring(normalizedRootLower.length());
            return rest.isEmpty() ? "/" : rest;
        }
        return null;
    }

    private static String stripTrailingSlashes(String path) {
        int end = path.length();
        while (end > 1 && path.charAt(end - 1) == '/') {
            end--;
        }
        return end == 0 ? "/" : path.substring(0, end);
    }

    private static List<String> splitNonEmptySegments(String path) {
        List<String> out = new ArrayList<>();
        for (String seg : path.split("/", -1)) {
            if (!seg.isEmpty()) {
                out.add(seg);
            }
        }
        return out;
    }

    private static boolean isAsciiOnly(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) > 0x7f) {
                return false;
            }
        }
        return true;
    }
}
