package com.reconhub.analysis;

import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Map;

/**
 * Groups a finding's {@code type} string into a coarse {@link Category} for scanning, filtering and
 * reporting. Pure string logic (no UI dependency) so both the Findings tab and the reporters can
 * share it. Keyword-based so it also classifies user-defined custom-rule findings.
 */
public final class FindingTaxonomy {

    // 0.43.7: categoryOf's own cost (lowercase copy + up to ~45 String.contains scans) was being paid
    // on every cell paint, every row-filter pass per tick, and twice per finding per export -- for a
    // value that's a pure function of `type`, and `type` only ever takes a few dozen distinct values
    // (one per finding-generating rule). Memoize it here rather than on Finding itself, since that
    // would mean a lazy field on every Finding instance for a value this cache already shares cheaply.
    private static final Map<String, Category> CACHE = new ConcurrentHashMap<>();

    private FindingTaxonomy() {}

    public enum Category {
        SECRET("Secret"),
        PII("PII"),
        AUTH("Auth"),
        MISCONFIG("Misconfig"),
        INFO_LEAK("Info leak"),
        API("API"),
        INJECTION("Injection"),
        CRYPTO("Crypto"),
        COMMENT("Comment"),
        OTHER("Other");

        private final String label;

        Category(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /** Maps a finding type to its category. Order matters — earlier checks win. Cached by {@code type}
     * (0.43.7) -- see {@link #CACHE}'s field comment. */
    public static Category categoryOf(String type) {
        if (type == null || type.isBlank()) {
            return Category.OTHER;
        }
        return CACHE.computeIfAbsent(type, FindingTaxonomy::compute);
    }

    private static Category compute(String type) {
        String t = type.toLowerCase(Locale.ROOT);

        // Client Flows (0.59.0) -- prefix first: the label is a fixed suffix, never a keyword for later branches.
        if (t.startsWith("client flow")) {
            return t.contains("idor") || t.contains("no auth") ? Category.AUTH : Category.API;
        }
        // Access-control leads (0.56.0) -- prefix match first: the label after the colon is a route family
        // or a parameter name ("redirect", "debug", ...) that later keyword branches would otherwise claim.
        if (t.startsWith("unauthenticated access:") || t.startsWith("hidden parameter in js:")) {
            return Category.AUTH;
        }
        // Request/response leads (0.57.0), same reason: the label after the colon is a field / family / issue
        // name ("password", "login", "kid header") that later branches would claim.
        if (t.startsWith("csrf candidate") || t.startsWith("file upload endpoint")
                || t.startsWith("auth flow endpoint:") || t.startsWith("mass assignment candidate:")) {
            return Category.AUTH;
        }
        if (t.startsWith("sensitive field in response:")) {
            return Category.PII;
        }
        if (t.startsWith("jwt weakness:")) {
            return Category.SECRET;
        }

        // JS deep-analysis families (0.47.0) checked first -- their names contain tokens ("cipher",
        // "cookie access", ...) that later branches (MISCONFIG's "cookie", SECRET's "key") would
        // otherwise claim.
        if (has(t, "crypto", "cipher", "jsencrypt", "sjcl", "base64", "jwt signing",
                "key/iv", "weak cipher", "weak hash")) {
            return Category.CRYPTO;
        }
        if (has(t, "eval", "function constructor", "innerhtml", "document.write", "insertadjacent",
                "settimeout", "setinterval", "postmessage", "message event", "dom xss",
                "cookie access", "html() sink", "dangerously")) {
            return Category.INJECTION;
        }
        // Sensitive routes referenced in JS (0.55.0) -- before API/INFO_LEAK, whose keywords
        // ("graphql", "debug", "exposed") some route family names contain.
        if (has(t, "sensitive route")) {
            return Category.AUTH;
        }
        // A leaked vendor key ("OpenAI API Key", ...) or a hardcoded key assignment is a secret;
        // only the API branch's "api key" keyword below (e.g. "API key header", a call site that
        // sends a key) is API inventory.
        if (t.endsWith(" api key") || t.startsWith("api key assignment")) {
            return Category.SECRET;
        }

        if (has(t, "cors", "csp", "cookie", "mixed content", "cacheable", "missing security header")) {
            return Category.MISCONFIG;
        }
        if (has(t, "graphql", "api spec", "spec exposed",
                "fetch", "axios", "xmlhttprequest", "xhr request", "ajax", "websocket", "sendbeacon",
                "httpclient", "api call", "api key", "authorization header", "request header",
                "credentials included", "baseurl", "method option")) {
            return Category.API;
        }
        if (has(t, "open redirect", "xss", "reflected param")) {
            return Category.INJECTION;
        }
        if (has(t, "role", "admin", "privile", "permission", "scope",
                "authorit", "access level", "clearance", "guard")) {
            return Category.AUTH;
        }
        if (has(t, "rrn", "주민", "card number", "phone", "email")) {
            return Category.PII;
        }
        if (has(t, "stack", "trace", "traceback", "exception", "error", "debug",
                "directory listing", "internal path", "version disclosure", "var_dump", "print_r",
                "s3", "blob", "storage", "private ipv4", "exposed", "backup",
                "feature flag", "non-prod", "internal/", "api base url", "bucket")) {
            return Category.INFO_LEAK;
        }
        if (has(t, "comment")) {
            return Category.COMMENT;
        }
        if (has(t, "key", "token", "secret", "jwt", "bearer", "basic auth",
                "password", "credential", "webhook", "private key", "in url")) {
            return Category.SECRET;
        }
        return Category.OTHER;
    }

    /** Convenience: category label for a type. */
    public static String labelOf(String type) {
        return categoryOf(type).label();
    }

    private static boolean has(String haystack, String... needles) {
        for (String n : needles) {
            if (haystack.contains(n)) {
                return true;
            }
        }
        return false;
    }
}
