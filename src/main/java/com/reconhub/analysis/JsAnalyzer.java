package com.reconhub.analysis;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import com.reconhub.core.DataStore;
import com.reconhub.core.HashUtil;
import com.reconhub.core.Hosts;
import com.reconhub.core.Settings;
import com.reconhub.export.JsFileWriter;
import com.reconhub.model.ClientFlow;
import com.reconhub.model.Finding;
import com.reconhub.model.JsAsset;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Collects a JavaScript body: dedups by SHA-256, optionally writes it to disk, and mines it for
 * endpoints (LinkFinder-style) and secrets (reusing {@link SecretScanner}).
 */
public final class JsAnalyzer {

    private static final int MAX_LINKS_PER_RULE = 500;
    private static final int PREVIEW_MAX = 160;
    private static final int PREVIEW_SAMPLES = 3;
    // 0.43.7: isInterestingLink used to call link.toLowerCase() (an allocation) + Pattern.compile(...)
    // (a fresh compile) on every candidate link -- up to MAX_LINKS_PER_RULE x jsLinkRules().size()
    // (2000 at current rule counts) per JS bundle. Hoisted to a static final, case-insensitive Pattern
    // so it's compiled once and needs no lowercased copy of the input.
    private static final Pattern MIME_LIKE =
            Pattern.compile("[a-z]+/[a-z0-9.+-]+", Pattern.CASE_INSENSITIVE);
    /** Cap on sensitive-route findings from one body (0.55.0) -- one bundle can't flood the tab. */
    private static final int MAX_ROUTES_PER_BODY = 30;
    // Hidden-parameter caps (0.56.0): names collected per body, and how many become findings.
    static final int MAX_PARAMS_PER_BODY = 200;
    private static final int MAX_PARAM_FINDINGS_PER_BODY = 30;
    public static final String HIDDEN_PARAM_PREFIX = "Hidden parameter in JS: ";
    /** A link ending in one of these is a static asset, never a "sensitive route". */
    private static final Set<String> STATIC_EXT = Set.of("css", "png", "jpg", "jpeg", "gif", "svg", "ico",
            "webp", "avif", "bmp", "woff", "woff2", "ttf", "otf", "eot", "map", "mp3", "mp4", "webm", "ogg",
            "wav", "pdf", "txt", "js", "mjs", "ts", "tsx", "jsx", "scss", "less");

    private final MontoyaApi api;   // nullable (headless tests); used only to log a save failure
    private final DataStore store;
    private final PatternRegistry patterns;
    private final SecretScanner secretScanner;
    // Flat JS rules whose matches are Leads (lead=true: key/IV value, internal host, bucket, API base);
    // the rest become per-file notes via JsStructuralAnalyzer (0.58.0).
    private final SecretScanner jsLeadScanner;
    private final JsStructuralAnalyzer.Rules structuralRules;
    private final CommentExtractor commentExtractor;
    private final SourceMapDetector sourceMapDetector;
    private final Settings settings;
    private final AtomicInteger saveFailures = new AtomicInteger();

    public JsAnalyzer(MontoyaApi api, DataStore store, PatternRegistry patterns,
                      SecretScanner secretScanner, SecretScanner jsLeadScanner,
                      JsStructuralAnalyzer.Rules structuralRules,
                      CommentExtractor commentExtractor,
                      SourceMapDetector sourceMapDetector, Settings settings) {
        this.api = api;
        this.store = store;
        this.patterns = patterns;
        this.secretScanner = secretScanner;
        this.jsLeadScanner = jsLeadScanner;
        this.structuralRules = structuralRules;
        this.commentExtractor = commentExtractor;
        this.sourceMapDetector = sourceMapDetector;
        this.settings = settings;
    }

    public void analyze(String url, String body, HttpRequestResponse messages) {
        analyze(url, body, messages, true);
    }

    /**
     * Inline {@code <script>} code and {@code <form>}s of an HTML page (0.68.0). The scripts are analyzed as
     * one JS asset {@code <page>#inline} (SHA dedup, so a template rendered on many pages runs once) without
     * a secret scan -- the HTML body was already secret-scanned as a response. Forms become endpoints (only
     * when not already known, so page reloads don't count as observations) and their field names join the
     * hidden-parameter wordlist / findings.
     */
    public void analyzeHtml(String pageUrl, String html, HttpRequestResponse messages) {
        if (pageUrl == null || html == null || html.isEmpty()) {
            return;
        }
        // Once per page path: inline code often embeds per-request values (nonces, CSRF tokens, timestamps),
        // so SHA dedup alone would add a new asset on every reload.
        String inline = inlineUrl(pageUrl);
        if (inlinePages.size() >= MAX_INLINE_PAGES) {
            inlinePages.clear();
        }
        String prevSha = inlinePages.get(inline);
        if (prevSha == null || !store.hasJsAsset(prevSha)) {      // re-runs after a data clear
            String js = HtmlInline.scripts(html);
            if (!js.isBlank()) {
                inlinePages.put(inline, HashUtil.sha256(js));
                analyze(inline, js, messages, false);
            }
        }
        recordForms(pageUrl, HtmlInline.forms(html, pageUrl), messages);
    }

    private static final int MAX_INLINE_PAGES = 20_000;
    private final java.util.Map<String, String> inlinePages = new java.util.concurrent.ConcurrentHashMap<>();   // page#inline -> sha

    /** {@code page#inline}: the page URL without query / fragment, marked as the page's inline code. */
    static String inlineUrl(String pageUrl) {
        int cut = pageUrl.length();
        int q = pageUrl.indexOf('?');
        if (q >= 0) cut = q;
        int h = pageUrl.indexOf('#');
        if (h >= 0) cut = Math.min(cut, h);
        return pageUrl.substring(0, cut) + "#inline";
    }

    private void recordForms(String pageUrl, List<HtmlInline.Form> forms, HttpRequestResponse messages) {
        Pattern interesting = patterns.jsParamInteresting();
        int recorded = 0;
        for (HtmlInline.Form f : forms) {
            String norm = f.normalizedUrl();
            if (!store.hasEndpoint(com.reconhub.model.Endpoint.key(f.method(), norm))) {
                store.recordEndpoint(f.method(), f.host(), f.path(), norm, 0, "", "html-form",
                        new java.util.TreeSet<>(f.fields()), null, Set.of(pageUrl));
            }
            for (String name : f.fields()) {
                store.recordJsParamName(name, pageUrl);
                boolean hidden = f.hidden().containsKey(name);
                if (recorded >= MAX_PARAM_FINDINGS_PER_BODY || !(hidden && isInterestingParam(name, interesting))) {
                    continue;
                }
                Finding finding = new Finding(HIDDEN_PARAM_PREFIX + name, Finding.Severity.LOW, name, pageUrl,
                        "hidden form field (" + f.method() + " " + norm + ")  |  Try: change its value (true / admin / "
                                + "another user's id) when submitting the form and diff the response", false);
                finding.setMessages(messages);
                store.recordFinding(finding);
                recorded++;
            }
        }
    }

    /** @param scanSecrets false for inline page code whose HTML body was already secret-scanned */
    public void analyze(String url, String body, HttpRequestResponse messages, boolean scanSecrets) {
        if (body == null || body.isBlank()) {
            return;
        }
        String sha = HashUtil.sha256(body);
        if (store.hasJsAsset(sha)) {
            return;   // identical bundle already processed
        }

        JsAsset asset = store.recordJsAsset(new JsAsset(url, sha, body.length()));
        asset.setMessages(messages);   // null for a manually-imported local file -- that's correct
        // Library / vendor / third-party code (0.55.0): still stored, saved, secret-scanned and
        // source-map-checked, but skips endpoint extraction + every deep-analysis pass unless the user
        // opted in -- those passes are where library code turned into noise (and the biggest CPU cost).
        asset.setKind(JsLibraryClassifier.shared().classify(url, body));
        boolean deep = !asset.isLibrary() || settings.isAnalyzeLibraryJs();

        if (settings.isSaveJsToDisk()) {
            try {
                asset.setSavedPath(
                        JsFileWriter.write(settings.getJsSaveDirectory(), url, sha, body).toString());
            } catch (IOException | RuntimeException e) {
                logSaveFailure(e);
            }
        }

        List<String> links = deep ? extractEndpoints(url, body, messages) : List.of();
        asset.setExtractedEndpoints(links.size());
        asset.setPreview(buildPreview(links, body));

        int secrets = scanSecrets ? secretScanner.scan(body, url, messages) : 0;
        asset.setExtractedSecrets(secrets);

        sourceMapDetector.checkJsBody(url, body, messages);
        if (!deep) {
            return;
        }

        // Deep JS analysis. Runs here (not only in TrafficIngestor.process) so a manually-imported JS
        // file is analyzed too. Flat lead rules → Findings (not counted into the "Secrets" column).
        if (jsLeadScanner != null) {
            jsLeadScanner.scan(body, url, messages);
        }
        recordHiddenParams(url, body, messages);
        // Structural pass (0.58.0): DOM XSS / pair Leads → Findings, everything unproven → file notes.
        recordStructural(asset, body, url, messages);

        if (settings.isRunPassiveChecks()) {
            commentExtractor.extractJs(body, url, messages);
        }
    }

    /** Runs {@link JsStructuralAnalyzer} and records its output: Leads as Findings, the rest as notes on
     * {@code asset}. */
    public void recordStructural(JsAsset asset, String body, String url, HttpRequestResponse messages) {
        recordStructural(asset, body, url, messages, false);
    }

    /**
     * Rebuilds a state-imported asset's notes and Leads from its stored JS (0.58.0 -- notes are never
     * serialized, so the state format is unchanged). Library JS follows the same gate as live analysis.
     * Leads already in the store are left alone so a re-import doesn't inflate their seen count.
     */
    public void rebuildFromStored(JsAsset asset, String body) {
        if (body == null || body.isEmpty() || (asset.isLibrary() && !settings.isAnalyzeLibraryJs())) {
            return;
        }
        recordStructural(asset, body, asset.getUrl(), asset.getMessages(), true);
    }

    private void recordStructural(JsAsset asset, String body, String url, HttpRequestResponse messages,
                                  boolean onlyNewLeads) {
        if (structuralRules == null) {
            return;
        }
        JsStructuralAnalyzer.Result r = JsStructuralAnalyzer.analyze(body, structuralRules);
        for (JsStructuralAnalyzer.Lead l : r.leads()) {
            Finding f = new Finding(l.type(), l.severity(), l.rawMatch(), url, l.evidence(), false);
            if (onlyNewLeads && store.hasFinding(f.key())) {
                continue;
            }
            f.setMessages(messages);
            store.recordFinding(f);
        }
        asset.setNotes(r.notes());
        recordClientFlows(r.flows(), url, messages);
    }

    /** Client Flows (0.59.0): one row per method + path template; repeats from other bundles merge in. */
    private void recordClientFlows(List<JsClientFlows.Hit> hits, String jsUrl, HttpRequestResponse messages) {
        if (hits.isEmpty()) {
            return;
        }
        String jsHost = Hosts.of(jsUrl);
        boolean secure = jsUrl == null || !jsUrl.startsWith("http://");
        for (JsClientFlows.Hit h : hits) {
            String host = ClientFlow.hostOf(h.path());
            ClientFlow f = store.recordClientFlow(new ClientFlow(h.method(), h.path(), host != null ? host : jsHost));
            if (f == null) {
                return;   // cap reached
            }
            f.merge(h.bodyKeys(), h.queryKeys(), h.auth(), h.function(), h.trigger(), h.via(), h.callSite(),
                    jsUrl, secure, messages);
        }
    }

    /** Logs a "Save JS to disk" failure, rate-limited: an unwritable directory fails for *every* JS
     * body, so logging each one would flood Burp's error log. */
    private void logSaveFailure(Exception e) {
        int n = saveFailures.incrementAndGet();
        if (api == null || (n > 3 && n % 100 != 0)) {
            return;
        }
        api.logging().logToError("ReconHub: saving JS to " + settings.getJsSaveDirectory()
                + " failed (failure #" + n + "; check Settings → JavaScript collection): " + e);
    }

    /** @return the distinct links discovered (insertion order), so the caller can both count them and
     * sample a few for {@link #buildPreview}. */
    private List<String> extractEndpoints(String jsUrl, String body, HttpRequestResponse messages) {
        String host = Hosts.of(jsUrl);
        // LinkedHashSet, not HashSet: preview sampling needs a deterministic order (the same body is
        // only ever analyzed once, due to SHA-256 dedup, so its preview must come out the same way
        // every time -- not depend on HashSet's unspecified iteration order).
        Set<String> seen = extractLinks(body, patterns.jsLinkRules());
        for (String link : seen) {
            String linkHost = link.startsWith("http") ? Hosts.of(link) : host;
            store.recordEndpoint("JS", linkHost, link, link, 0, "", "js", Set.of(), null, Set.of(jsUrl));
        }
        recordSensitiveRoutes(seen, jsUrl, messages);
        return new ArrayList<>(seen);
    }

    /** Longest string / template literal the link rules are run on. */
    static final int MAX_LINK_LITERAL = 4000;

    /**
     * Links in a JS body (0.68.0): the link rules run on each string / template-literal token, so paths in
     * comments and regex literals no longer count, and a template like {@code `/api/users/${id}`} becomes
     * {@code /api/users/{id}} (it used to be dropped). Bodies over the structural-analysis cap fall back to
     * the rules over the raw text. Distinct links, first-seen order. Pure/static for headless testing.
     */
    static Set<String> extractLinks(String body, List<PatternRegistry.JsLinkRule> rules) {
        Set<String> seen = new LinkedHashSet<>();
        int budget = MAX_LINKS_PER_RULE * Math.max(1, rules.size());
        if (body.length() > JsStructuralAnalyzer.MAX_INPUT) {
            for (PatternRegistry.JsLinkRule rule : rules) {
                collect(rule.pattern.matcher(body), seen, MAX_LINKS_PER_RULE);
            }
            return seen;
        }
        JsLexer lx = JsLexer.tokenize(body);
        for (int t = 0; t < lx.size() && seen.size() < budget; t++) {
            byte k = lx.kind(t);
            if (k != JsLexer.STRING && k != JsLexer.TEMPLATE) {
                continue;
            }
            int len = lx.end(t) - lx.start(t);
            if (len < 4 || len > MAX_LINK_LITERAL) {
                continue;
            }
            String tok = lx.text(t);
            if (k == JsLexer.TEMPLATE && tok.contains("${")) {
                String tpl = JsClientFlows.templateLiteral(tok).trim();
                if (isTemplateLink(tpl) && isInterestingLink(tpl)) {
                    seen.add(tpl);
                }
                continue;
            }
            // the rules expect a quoted literal; a backtick template without ${} is quoted the same way
            String quoted = k == JsLexer.TEMPLATE ? '"' + tok.substring(1, Math.max(1, tok.length() - 1)) + '"' : tok;
            for (PatternRegistry.JsLinkRule rule : rules) {
                collect(rule.pattern.matcher(quoted), seen, budget);
            }
        }
        return seen;
    }

    private static void collect(Matcher m, Set<String> seen, int budget) {
        int hits = 0;
        while (hits < budget && m.find()) {
            hits++;
            String link = m.groupCount() >= 1 && m.group(1) != null ? m.group(1) : m.group();
            link = link.trim();
            if (isInterestingLink(link)) {
                seen.add(link);
            }
        }
    }

    /** A converted template literal that is a path: URL-safe characters only, a '/', and some literal text
     * besides the {placeholders}. */
    static boolean isTemplateLink(String tpl) {
        if (tpl.length() < 3 || tpl.length() > 300 || tpl.indexOf('/') < 0) {
            return false;
        }
        boolean literalLetter = false;
        int depth = 0;
        for (int i = 0; i < tpl.length(); i++) {
            char c = tpl.charAt(i);
            if (c == '{') depth++;
            else if (c == '}') depth--;
            else if (!(Character.isLetterOrDigit(c) || "_?&=/-#.:%~+,;@".indexOf(c) >= 0) || c > 127) return false;
            else if (depth == 0 && Character.isLetter(c)) literalLetter = true;
        }
        return literalLetter && depth == 0
                && (tpl.startsWith("/") || tpl.startsWith("http://") || tpl.startsWith("https://") || tpl.startsWith("{"));
    }

    /** One finding per (route rule, route) for links that look like sensitive surface (0.55.0) -- the
     * how-to-test note rides in the evidence, like every other actionable JS finding. */
    private void recordSensitiveRoutes(Set<String> links, String jsUrl, HttpRequestResponse messages) {
        List<PatternRegistry.SecretRule> rules = patterns.jsRouteRules();
        if (rules.isEmpty()) {
            return;
        }
        int recorded = 0;
        for (String link : links) {
            if (recorded >= MAX_ROUTES_PER_BODY) {
                break;
            }
            PatternRegistry.SecretRule rule = routeRuleFor(link, rules);
            if (rule == null) {
                continue;
            }
            String evidence = "route referenced in JS" + (rule.note == null ? "" : "  |  Try: " + rule.note);
            Finding f = new Finding(rule.name, rule.severity, link, jsUrl, evidence, false);
            f.setMessages(messages);
            store.recordFinding(f);
            recorded++;
        }
    }

    /** Hidden parameters (0.56.0): every name goes to the wordlist; names matching the "interesting" list
     * become one finding each (deduped by name across bundles) with a how-to-test hint. */
    private void recordHiddenParams(String jsUrl, String body, HttpRequestResponse messages) {
        if (patterns.jsParamRules().isEmpty()) {
            return;
        }
        Pattern interesting = patterns.jsParamInteresting();
        int recorded = 0;
        for (String name : paramNames(body, patterns.jsParamRules())) {
            store.recordJsParamName(name, jsUrl);
            if (recorded >= MAX_PARAM_FINDINGS_PER_BODY || !isInterestingParam(name, interesting)) {
                continue;
            }
            Finding f = new Finding(HIDDEN_PARAM_PREFIX + name, Finding.Severity.LOW, name, jsUrl,
                    "parameter referenced in JS  |  Try: add ?" + name + "=1 (or true / admin / another "
                            + "user's id) to the endpoints that use it and diff the response", false);
            f.setMessages(messages);
            store.recordFinding(f);
            recorded++;
        }
    }

    /** Distinct parameter names (group 1) the rules find in {@code body}, insertion order, capped at
     * {@link #MAX_PARAMS_PER_BODY}. Pure/static for headless testing. */
    static Set<String> paramNames(String body, List<PatternRegistry.JsLinkRule> rules) {
        Set<String> names = new LinkedHashSet<>();
        for (PatternRegistry.JsLinkRule rule : rules) {
            Matcher m = rule.pattern.matcher(body);
            while (names.size() < MAX_PARAMS_PER_BODY && m.find()) {
                String n = m.groupCount() >= 1 ? m.group(1) : null;
                if (n != null && n.length() >= 2) {
                    names.add(n);
                }
            }
        }
        return names;
    }

    static boolean isInterestingParam(String name, Pattern interesting) {
        return interesting != null && interesting.matcher(name).find();
    }

    /** The first route rule matching {@code link}'s path, or null (static assets never match). Pure/
     * static for headless testing. */
    public static PatternRegistry.SecretRule routeRuleFor(String link, List<PatternRegistry.SecretRule> rules) {
        String path = routePath(link);
        if (path.isEmpty() || isStaticAsset(path)) {
            return null;
        }
        for (PatternRegistry.SecretRule r : rules) {
            if (r.pattern.matcher(path).find()) {
                return r;
            }
        }
        return null;
    }

    /** {@code link}'s path for route matching / "seen in traffic" lookup: scheme+host and fragment
     * dropped, query kept off, leading '/' ensured, trailing '/' trimmed. Public so the JS Analysis
     * tab's Seen column normalizes captured endpoint paths the same way. */
    public static String routePath(String link) {
        if (link == null) {
            return "";
        }
        String p = link.trim();
        int scheme = p.indexOf("://");
        if (scheme >= 0) {
            int slash = p.indexOf('/', scheme + 3);
            p = slash < 0 ? "/" : p.substring(slash);
        } else if (p.startsWith("//")) {
            int slash = p.indexOf('/', 2);
            p = slash < 0 ? "/" : p.substring(slash);
        }
        int cut = p.length();
        int q = p.indexOf('?');
        if (q >= 0) cut = Math.min(cut, q);
        int h = p.indexOf('#');
        if (h >= 0) cut = Math.min(cut, h);
        p = p.substring(0, cut);
        if (p.startsWith("./")) {
            p = p.substring(1);
        }
        if (!p.startsWith("/")) {
            p = "/" + p;
        }
        while (p.length() > 1 && p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        return p;
    }

    private static boolean isStaticAsset(String path) {
        int slash = path.lastIndexOf('/');
        int dot = path.lastIndexOf('.');
        return dot > slash && STATIC_EXT.contains(path.substring(dot + 1).toLowerCase(Locale.ROOT));
    }

    /**
     * A short, identifying hint for a JS asset that's more useful than a code snippet at telling
     * hash-named code-split chunks apart: a webpack/Vite chunk's first ~100 characters are near-
     * identical boilerplate across every chunk, but "talks to /api/admin/users" instantly identifies
     * one. Falls back to a code snippet only when no links were found in this body.
     */
    static String buildPreview(List<String> links, String body) {
        List<String> samples = pickSamples(links, PREVIEW_SAMPLES);
        if (samples.isEmpty()) {
            return JsBeautifier.snippet(body, PREVIEW_MAX);
        }
        String joined = String.join(", ", samples);
        return joined.length() > PREVIEW_MAX ? joined.substring(0, PREVIEW_MAX) + "…" : joined;
    }

    /** Prioritizes API-ish paths, then any absolute path, then everything else. */
    private static List<String> pickSamples(List<String> links, int max) {
        List<String> out = new ArrayList<>(max);
        for (String l : links) {
            if (out.size() >= max) break;
            if (l.contains("/api")) out.add(l);
        }
        for (String l : links) {
            if (out.size() >= max) break;
            if (!out.contains(l) && l.startsWith("/")) out.add(l);
        }
        for (String l : links) {
            if (out.size() >= max) break;
            if (!out.contains(l)) out.add(l);
        }
        return out;
    }

    private static boolean isInterestingLink(String link) {
        if (link.length() < 3 || link.length() > 300) {
            return false;
        }
        // Cheap checks first (0.43.7) -- template placeholders are plain contains() scans, tried before
        // the regex below so most non-interesting candidates never reach it.
        if (link.contains("${") || link.contains("{{") || link.contains("<%")) {
            return false;
        }
        // Drop obvious noise: mime types, pure file extensions ("text/html", "image/png").
        if (MIME_LIKE.matcher(link).matches()) {
            return false;
        }
        return link.startsWith("/") || link.startsWith("http") || link.contains("/");
    }

}
