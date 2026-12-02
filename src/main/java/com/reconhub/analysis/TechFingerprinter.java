package com.reconhub.analysis;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.reconhub.core.DataStore;
import com.reconhub.model.Finding;
import com.reconhub.model.TechInfo;

import java.util.Set;
import java.util.regex.Matcher;

/**
 * Identifies server-side / client-side technology per host from response headers, cookies and body,
 * and records the checklist of missing security headers (computed on HTML documents only).
 */
public final class TechFingerprinter {

    private final DataStore store;
    private final PatternRegistry patterns;

    public TechFingerprinter(DataStore store, PatternRegistry patterns) {
        this.store = store;
        this.patterns = patterns;
    }

    /** @param body the response body already decoded by the caller (0.43.7) -- {@code TrafficIngestor}
     * decodes every response once for its own scanners, so this no longer re-decodes the same bytes
     * just for the "body" tech rules. Pass {@code null} if truly unavailable; body rules are simply
     * skipped then, same as before when decoding failed.
     * @param url the request URL; its scheme decides whether HSTS is expected. */
    public void fingerprint(String host, String url, HttpResponse response, String contentType, String body) {
        if (host == null || host.isBlank() || response == null) {
            return;
        }
        TechInfo ti = store.techForHost(host);

        String cookieJar = collectSetCookies(response);

        for (PatternRegistry.TechRule rule : patterns.techRules()) {
            switch (rule.source) {
                case "header" -> {
                    String value = response.headerValue(rule.header);
                    if (value != null) {
                        addIfMatch(ti, rule, value);
                    }
                }
                case "cookie" -> addIfMatch(ti, rule, cookieJar);
                case "body" -> {
                    if (isHtml(contentType) && body != null) {
                        addIfMatch(ti, rule, body);
                    }
                }
                default -> { /* unknown source ignored */ }
            }
        }

        if (isHtml(contentType)) {
            boolean https = url != null && url.regionMatches(true, 0, "https://", 0, 8);
            Set<String> missing = HeaderChecks.missingSecurityHeaders(patterns.securityHeaders(),
                    response::headerValue, https);
            ti.setMissingSecurityHeaders(missing);
            // Also surface as a Finding (not just the Tech tab) so it flows into severity counts and
            // the SARIF/JSON/HTML/MD exports. Keyed per host (not per value) so repeated computations
            // for the same host just bump the seen-count instead of piling up duplicate findings; the
            // tradeoff is that if the missing-header set later shrinks/grows for the same host, the
            // evidence text keeps showing the first-seen set rather than the latest one.
            if (!missing.isEmpty()) {
                store.recordFinding(new Finding("Missing security headers", Finding.Severity.LOW,
                        "missing-headers|" + host, (https ? "https://" : "http://") + host,
                        String.join(", ", missing), false));
            }
        }
    }

    private void addIfMatch(TechInfo ti, PatternRegistry.TechRule rule, String text) {
        if (text == null || text.isEmpty()) {
            return;
        }
        Matcher m = rule.match.matcher(text);
        if (m.find()) {
            ti.addTechnology(substitute(rule.tech, m));
        }
    }

    /** Replaces {@code $1} in a tech label with capture group 1, when present. */
    private static String substitute(String tech, Matcher m) {
        if (tech != null && tech.contains("$1") && m.groupCount() >= 1 && m.group(1) != null) {
            return tech.replace("$1", m.group(1).trim());
        }
        return tech == null ? "" : tech.replace("$1", "").trim();
    }

    private static String collectSetCookies(HttpResponse response) {
        StringBuilder sb = new StringBuilder();
        for (HttpHeader h : response.headers()) {
            if ("Set-Cookie".equalsIgnoreCase(h.name())) {
                sb.append(h.value()).append('\n');
            }
        }
        return sb.toString();
    }

    private static boolean isHtml(String contentType) {
        return contentType != null && contentType.toLowerCase().contains("html");
    }
}
