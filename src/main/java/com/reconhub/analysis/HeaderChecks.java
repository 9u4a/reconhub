package com.reconhub.analysis;

import com.reconhub.model.Finding;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Pure header-level checks shared by {@link MisconfigInspector}, {@link RequestInspector} and
 * {@link TechFingerprinter}: the inspectors turn Montoya headers into plain name/value pairs and record
 * what comes back, so every verdict here is testable headless. Nothing here sends traffic.
 */
public final class HeaderChecks {

    /** One check result; the caller wraps it in a {@link Finding} with its url / messages. */
    public record Hit(Finding.Severity severity, String type, String key, String evidence) {
    }

    public static final String DEBUG_HEADER_TYPE = "Debug header exposed";
    public static final String VERSION_TYPE = "Version disclosure in header";
    public static final String BASIC_AUTH_TYPE = "Basic auth credentials in request";
    public static final String CORS_NULL_TYPE = "CORS null origin";
    public static final String SAMESITE_NONE_TYPE = "Cookie SameSite=None";

    // Response headers that only a framework's debug / profiler mode adds (Symfony profiler, Laravel
    // Clockwork / Debugbar, MiniProfiler, IIS Express, Xdebug profiler, generic X-Debug*). Lower-case.
    private static final Set<String> DEBUG_HEADERS = Set.of(
            "x-debug-token", "x-debug-token-link", "x-clockwork-id", "x-clockwork-version",
            "phpdebugbar-id", "x-miniprofiler-ids", "x-sourcefiles", "x-xdebug-profile-filename",
            "x-debug", "x-debug-info");
    // Headers whose value commonly carries a product version.
    private static final Set<String> VERSION_HEADERS = Set.of(
            "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator");
    private static final Pattern VERSION = Pattern.compile("\\d{1,4}\\.\\d{1,4}");
    private static final int MAX_VALUE = 200;

    // Third-party analytics / ad cookies: read by script on purpose, so HttpOnly / SameSite findings on
    // them are noise. Exact names, then prefixes (with their separator so "_gateway" isn't "_gat").
    private static final Set<String> ANALYTICS_NAMES = Set.of("_ga", "_gid", "_gat", "_fbp", "_fbc", "_clck",
            "_clsk", "_uetsid", "_uetvid", "__utma", "__utmb", "__utmc", "__utmt", "__utmz");
    private static final String[] ANALYTICS_PREFIXES = {"_ga_", "_gat_", "_gcl_", "_hj", "ajs_", "_pk_", "amp_"};

    private HeaderChecks() {
    }

    /** Debug / profiler headers in a response, one hit per header name. */
    public static List<Hit> debugHeaders(String host, List<Map.Entry<String, String>> headers) {
        List<Hit> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (Map.Entry<String, String> h : headers) {
            String n = h.getKey() == null ? "" : h.getKey().toLowerCase(Locale.ROOT);
            if (DEBUG_HEADERS.contains(n) && seen.add(n)) {
                out.add(new Hit(Finding.Severity.MEDIUM, DEBUG_HEADER_TYPE, host + "|debughdr|" + n,
                        h.getKey() + ": " + clip(h.getValue())));
            }
        }
        return out;
    }

    /** Server / X-Powered-By (etc.) values that include a version number, one hit per header name. */
    public static List<Hit> versionDisclosure(String host, List<Map.Entry<String, String>> headers) {
        List<Hit> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (Map.Entry<String, String> h : headers) {
            String n = h.getKey() == null ? "" : h.getKey().toLowerCase(Locale.ROOT);
            String v = h.getValue();
            if (VERSION_HEADERS.contains(n) && v != null && VERSION.matcher(v).find() && seen.add(n)) {
                out.add(new Hit(Finding.Severity.INFO, VERSION_TYPE, host + "|version|" + n,
                        h.getKey() + ": " + clip(v)));
            }
        }
        return out;
    }

    /** {@code Authorization: Basic ...} on a request: HIGH over http (cleartext), MEDIUM over https (a
     * reusable password on every request). The evidence never carries the credentials. */
    public static Hit basicAuth(String host, String authorization, boolean https) {
        if (authorization == null || !authorization.trim().toLowerCase(Locale.ROOT).startsWith("basic ")) {
            return null;
        }
        return https
                ? new Hit(Finding.Severity.MEDIUM, BASIC_AUTH_TYPE, host + "|basic",
                        "Authorization: Basic (credentials redacted) -- a reusable password on every request")
                : new Hit(Finding.Severity.HIGH, BASIC_AUTH_TYPE, host + "|basic",
                        "Authorization: Basic (credentials redacted) sent over cleartext http");
    }

    /** {@code Access-Control-Allow-Origin: null} -- a sandboxed iframe or data: page has origin "null", so
     * any site can satisfy it. HIGH with credentials, else LOW; null when ACAO isn't "null". */
    public static Hit corsNullOrigin(String acao, boolean credentials) {
        if (acao == null || !"null".equalsIgnoreCase(acao.trim())) {
            return null;
        }
        return credentials
                ? new Hit(Finding.Severity.HIGH, CORS_NULL_TYPE + " +creds", "acao=null|cred", "ACAO=null +creds")
                : new Hit(Finding.Severity.LOW, CORS_NULL_TYPE, "acao=null", "ACAO=null");
    }

    /** Attribute checks for one {@code Set-Cookie} value. Secure is only expected over https; analytics
     * cookies skip HttpOnly / SameSite and get Secure at INFO. */
    public static List<Hit> cookieFlags(String host, String setCookie, boolean https) {
        List<Hit> out = new ArrayList<>();
        if (setCookie == null) {
            return out;
        }
        String[] parts = setCookie.split(";");
        String name = cookieName(parts[0]);
        boolean httpOnly = false;
        boolean secure = false;
        String sameSite = null;
        for (int i = 1; i < parts.length; i++) {
            String a = parts[i].trim();
            int eq = a.indexOf('=');
            String an = (eq < 0 ? a : a.substring(0, eq)).trim().toLowerCase(Locale.ROOT);
            switch (an) {
                case "httponly" -> httpOnly = true;
                case "secure" -> secure = true;
                case "samesite" -> sameSite = eq < 0 ? "" : a.substring(eq + 1).trim().toLowerCase(Locale.ROOT);
                default -> { /* other attributes are irrelevant here */ }
            }
        }
        boolean analytics = isAnalyticsCookie(name);
        if (!httpOnly && !analytics) {
            out.add(new Hit(Finding.Severity.LOW, "Cookie no HttpOnly", host + "|" + name + "|httponly",
                    name + ": no HttpOnly"));
        }
        if (https && !secure) {
            out.add(new Hit(analytics ? Finding.Severity.INFO : Finding.Severity.LOW, "Cookie no Secure",
                    host + "|" + name + "|secure", name + ": no Secure"));
        }
        if (!analytics) {
            if (sameSite == null) {
                out.add(new Hit(Finding.Severity.INFO, "Cookie no SameSite", host + "|" + name + "|samesite",
                        name + ": no SameSite"));
            } else if (sameSite.equals("none")) {
                out.add(new Hit(Finding.Severity.INFO, SAMESITE_NONE_TYPE, host + "|" + name + "|samesite-none",
                        name + ": SameSite=None (sent on cross-site requests)"
                                + (secure ? "" : "; no Secure, so browsers drop it")));
            }
        }
        return out;
    }

    static boolean isAnalyticsCookie(String name) {
        String n = name == null ? "" : name.toLowerCase(Locale.ROOT);
        if (ANALYTICS_NAMES.contains(n)) {
            return true;
        }
        for (String p : ANALYTICS_PREFIXES) {
            if (n.startsWith(p)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The wanted security headers this HTML response lacks. HSTS is only expected over https; a CSP
     * {@code frame-ancestors} directive stands in for X-Frame-Options; X-Content-Type-Options counts only
     * when its value is {@code nosniff}.
     *
     * @param headerValue case-insensitive header lookup (null when absent)
     */
    public static Set<String> missingSecurityHeaders(List<String> wanted, Function<String, String> headerValue,
                                                     boolean https) {
        Set<String> missing = new LinkedHashSet<>();
        for (String header : wanted) {
            String n = header.toLowerCase(Locale.ROOT);
            String v = headerValue.apply(header);
            switch (n) {
                case "strict-transport-security" -> {
                    if (https && v == null) {
                        missing.add(header);
                    }
                }
                case "x-frame-options" -> {
                    String csp = headerValue.apply("Content-Security-Policy");
                    boolean ancestors = csp != null && csp.toLowerCase(Locale.ROOT).contains("frame-ancestors");
                    if (v == null && !ancestors) {
                        missing.add(header);
                    }
                }
                case "x-content-type-options" -> {
                    if (v == null || !v.trim().equalsIgnoreCase("nosniff")) {
                        missing.add(header);
                    }
                }
                default -> {
                    if (v == null) {
                        missing.add(header);
                    }
                }
            }
        }
        return missing;
    }

    private static String cookieName(String nameValue) {
        int eq = nameValue.indexOf('=');
        String n = eq > 0 ? nameValue.substring(0, eq).trim() : nameValue.trim();
        return n.isEmpty() ? "(cookie)" : n;
    }

    private static String clip(String v) {
        if (v == null) {
            return "";
        }
        return v.length() > MAX_VALUE ? v.substring(0, MAX_VALUE) + "..." : v;
    }
}
