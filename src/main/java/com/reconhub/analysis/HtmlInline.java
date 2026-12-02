package com.reconhub.analysis;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * What an HTML page carries besides markup (0.68.0): its inline {@code <script>} code (so it gets the same JS
 * analysis as a bundle) and its {@code <form>}s (action, method, field names). Plain {@code indexOf} scanning
 * over a lower-cased copy -- no regex over the document -- with per-block and per-document caps. Pure/static.
 */
public final class HtmlInline {

    static final int MAX_HTML = 4 * 1024 * 1024;
    static final int MAX_SCRIPT_BLOCK = 512 * 1024;
    static final int MAX_SCRIPT_TOTAL = 2 * 1024 * 1024;
    static final int MAX_FORMS = 50;
    static final int MAX_FIELDS = 100;

    // Script types that are JavaScript; anything else (JSON, ld+json, templates, importmap) is skipped.
    private static final Set<String> JS_TYPES = Set.of("", "module", "text/javascript", "application/javascript",
            "text/ecmascript", "application/ecmascript", "application/x-javascript", "text/jsx", "text/babel");

    /** One form: absolute action URL (null when it couldn't be resolved), upper-case method, field names in
     * page order, and which of them are {@code type=hidden} (name -> value). */
    public record Form(String action, String method, List<String> fields, Map<String, String> hidden) {

        /** {@code scheme://host[:port]/path}, plus {@code ?sorted,names} for a GET form -- the same shape
         * {@link EndpointExtractor} gives captured requests, so a submitted form lands on the same row. */
        public String normalizedUrl() {
            URI u = URI.create(action);
            StringBuilder sb = new StringBuilder(u.getScheme()).append("://").append(u.getHost());
            int port = u.getPort();
            boolean def = port < 0 || ("http".equalsIgnoreCase(u.getScheme()) && port == 80)
                    || ("https".equalsIgnoreCase(u.getScheme()) && port == 443);
            if (!def) sb.append(':').append(port);
            String path = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
            sb.append(path);
            Set<String> q = new TreeSet<>();
            if (u.getRawQuery() != null) {
                for (String part : u.getRawQuery().split("&")) {
                    int eq = part.indexOf('=');
                    String k = eq >= 0 ? part.substring(0, eq) : part;
                    if (!k.isEmpty()) q.add(k);
                }
            }
            if (method.equals("GET")) q.addAll(fields);
            if (!q.isEmpty()) sb.append('?').append(String.join("&", q));
            return sb.toString();
        }

        public String host() {
            return URI.create(action).getHost();
        }

        public String path() {
            String p = URI.create(action).getRawPath();
            return p == null || p.isEmpty() ? "/" : p;
        }
    }

    private HtmlInline() {
    }

    /** Cheap "is this an HTML document" test on the first 4K: a leading '<' and a typical tag. */
    public static boolean looksLikeHtml(String body) {
        if (body == null) return false;
        int i = 0;
        int n = Math.min(body.length(), 4096);
        while (i < n && (Character.isWhitespace(body.charAt(i)) || body.charAt(i) == '﻿')) i++;
        if (i >= n || body.charAt(i) != '<') return false;
        String head = body.substring(i, n).toLowerCase(Locale.ROOT);
        for (String t : new String[]{"<!doctype", "<html", "<head", "<body", "<script", "<meta", "<div", "<form"}) {
            if (head.contains(t)) return true;
        }
        return false;
    }

    /** Inline JavaScript blocks (no {@code src}, JS type), joined with {@code ;} separators; "" when none. */
    public static String scripts(String html) {
        if (html == null || html.isEmpty()) return "";
        String doc = html.length() > MAX_HTML ? html.substring(0, MAX_HTML) : html;
        String lower = doc.toLowerCase(Locale.ROOT);
        StringBuilder out = new StringBuilder();
        int from = 0;
        while (out.length() < MAX_SCRIPT_TOTAL) {
            int open = lower.indexOf("<script", from);
            if (open < 0) break;
            int gt = lower.indexOf('>', open);
            if (gt < 0) break;
            int close = lower.indexOf("</script", gt + 1);
            if (close < 0) close = doc.length();
            Map<String, String> attrs = attributes(doc.substring(open + 7, gt));
            String type = attrs.getOrDefault("type", "").trim().toLowerCase(Locale.ROOT);
            int semi = type.indexOf(';');
            if (semi >= 0) type = type.substring(0, semi).trim();
            if (!attrs.containsKey("src") && JS_TYPES.contains(type)) {
                String code = doc.substring(gt + 1, close);
                if (!code.isBlank()) {
                    if (code.length() > MAX_SCRIPT_BLOCK) code = code.substring(0, MAX_SCRIPT_BLOCK);
                    if (out.length() > 0) out.append("\n;\n");
                    out.append(code);
                }
            }
            from = close + 1;
        }
        return out.length() > MAX_SCRIPT_TOTAL ? out.substring(0, MAX_SCRIPT_TOTAL) : out.toString();
    }

    /** The page's forms, actions resolved against {@code pageUrl}; {@code javascript:} / non-http actions
     * are dropped. */
    public static List<Form> forms(String html, String pageUrl) {
        List<Form> out = new ArrayList<>();
        if (html == null || html.isEmpty()) return out;
        String doc = html.length() > MAX_HTML ? html.substring(0, MAX_HTML) : html;
        String lower = doc.toLowerCase(Locale.ROOT);
        int from = 0;
        while (out.size() < MAX_FORMS) {
            int open = lower.indexOf("<form", from);
            if (open < 0) break;
            int gt = lower.indexOf('>', open);
            if (gt < 0) break;
            int end = lower.indexOf("</form", gt);
            if (end < 0) end = Math.min(doc.length(), gt + 200_000);
            Map<String, String> fa = attributes(doc.substring(open + 5, gt));
            String action = resolve(pageUrl, fa.getOrDefault("action", ""));
            String method = fa.getOrDefault("method", "GET").trim().toUpperCase(Locale.ROOT);
            if (!method.equals("POST")) method = "GET";   // dialog / unknown -> GET, like the browser
            Set<String> fields = new LinkedHashSet<>();
            Map<String, String> hidden = new LinkedHashMap<>();
            String inner = lower.substring(gt + 1, end);
            int p = 0;
            while (fields.size() < MAX_FIELDS) {
                int tag = nextFieldTag(inner, p);
                if (tag < 0) break;
                int tgt = inner.indexOf('>', tag);
                if (tgt < 0) break;
                int nameEnd = tag + 1;
                while (nameEnd < tgt && Character.isLetter(inner.charAt(nameEnd))) nameEnd++;
                Map<String, String> ia = attributes(doc.substring(gt + 1 + nameEnd, gt + 1 + tgt));
                String name = ia.get("name");
                if (name != null && !name.isBlank()) {
                    fields.add(name);
                    if ("hidden".equalsIgnoreCase(ia.getOrDefault("type", ""))) {
                        hidden.put(name, ia.getOrDefault("value", ""));
                    }
                }
                p = tgt + 1;
            }
            if (action != null) out.add(new Form(action, method, List.copyOf(fields), hidden));
            from = end + 1;
        }
        return out;
    }

    private static int nextFieldTag(String s, int from) {
        int best = -1;
        for (String t : new String[]{"<input", "<select", "<textarea", "<button"}) {
            int i = s.indexOf(t, from);
            while (i >= 0) {
                char after = i + t.length() < s.length() ? s.charAt(i + t.length()) : '>';
                if (Character.isWhitespace(after) || after == '>' || after == '/') break;
                i = s.indexOf(t, i + 1);
            }
            if (i >= 0 && (best < 0 || i < best)) best = i;
        }
        return best;
    }

    /** Absolute http(s) URL for a form action ("" = the page itself), or null. */
    static String resolve(String pageUrl, String action) {
        String a = action == null ? "" : action.trim().replace("&amp;", "&");
        if (a.toLowerCase(Locale.ROOT).startsWith("javascript:")) return null;
        try {
            URI base = URI.create(pageUrl);
            URI u = a.isEmpty() ? base : base.resolve(a.replace(" ", "%20"));
            String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
            if (!(scheme.equals("http") || scheme.equals("https")) || u.getHost() == null) return null;
            String path = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
            return scheme + "://" + u.getRawAuthority() + path + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery());
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Attributes of a tag body ({@code name="v" n2='v' bare}), names lower-cased, first occurrence wins. */
    static Map<String, String> attributes(String s) {
        Map<String, String> out = new LinkedHashMap<>();
        int i = 0;
        int n = s.length();
        while (i < n && out.size() < 64) {
            while (i < n && (Character.isWhitespace(s.charAt(i)) || s.charAt(i) == '/')) i++;
            int ns = i;
            while (i < n && !Character.isWhitespace(s.charAt(i)) && s.charAt(i) != '=' && s.charAt(i) != '>'
                    && s.charAt(i) != '/') i++;
            if (i == ns) { i++; continue; }
            String name = s.substring(ns, i).toLowerCase(Locale.ROOT);
            while (i < n && Character.isWhitespace(s.charAt(i))) i++;
            String value = "";
            if (i < n && s.charAt(i) == '=') {
                i++;
                while (i < n && Character.isWhitespace(s.charAt(i))) i++;
                if (i < n && (s.charAt(i) == '"' || s.charAt(i) == '\'')) {
                    char q = s.charAt(i);
                    int close = s.indexOf(q, i + 1);
                    if (close < 0) close = n;
                    value = s.substring(i + 1, close);
                    i = close + 1;
                } else {
                    int vs = i;
                    while (i < n && !Character.isWhitespace(s.charAt(i)) && s.charAt(i) != '>') i++;
                    value = s.substring(vs, i);
                }
            }
            out.putIfAbsent(name, value);
        }
        return out;
    }
}
