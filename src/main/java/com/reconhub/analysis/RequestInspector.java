package com.reconhub.analysis;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.reconhub.core.DataStore;
import com.reconhub.core.Hosts;
import com.reconhub.model.Finding;

import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Passive request-side checks that need the request parameters (and, when present, the response):
 * Basic-auth credentials on the request, secrets/tokens carried in the URL, redirect parameters reflected into a {@code Location} header
 * (open-redirect candidate), and request parameter values reflected unencoded into an HTML response
 * (XSS test candidate). All findings are deduplicated; no traffic is generated.
 */
public final class RequestInspector {

    private static final int MAX_PER_RESPONSE = 20;

    // Config/credential files that should never be web-served (fired only on a 2xx response).
    private static final Pattern SENSITIVE_FILE = Pattern.compile(
            "(?:^|/)(?:\\.env(?:\\.[a-z]+)?|\\.git/(?:config|head)?|\\.svn/|\\.htpasswd|\\.htaccess|"
            + "wp-config\\.php(?:\\.(?:bak|old|save|orig|txt))?|id_rsa|id_dsa|\\.ds_store|"
            + "\\.aws/credentials|\\.npmrc|\\.pypirc|docker-compose\\.ya?ml)(?:$|[?#])",
            Pattern.CASE_INSENSITIVE);
    // Source/DB backups that leak code or data.
    private static final Pattern BACKUP_FILE = Pattern.compile(
            "\\.(?:bak|old|orig|save|swp|swo|sql|sql\\.gz|dump|backup)(?:$|[?#])",
            Pattern.CASE_INSENSITIVE);
    // Active/passive sub-resources loaded over http on an https page (mixed content).
    private static final Pattern MIXED_CONTENT =
            Pattern.compile("(?i)(?:src|srcset)\\s*=\\s*[\"']http://");

    private final DataStore store;
    // 0.68.0: per-host body fingerprints of sensitive-path 2xx responses (soft-404 / SPA catch-all).
    private final ExposedPaths.CatchAll catchAll = new ExposedPaths.CatchAll();

    public RequestInspector(DataStore store) {
        this.store = store;
    }

    /** @param params {@code request.parameters()}, parsed once by the caller and shared with
     * {@code EndpointExtractor}/{@code ParameterExtractor} (0.43.7) -- see
     * {@code EndpointExtractor.extract}'s javadoc. */
    public void inspect(HttpRequest request, HttpResponse response, List<ParsedHttpParameter> params,
                        String url, String contentType, String body, HttpRequestResponse rr) {
        if (request == null) {
            return;
        }
        String host = Hosts.of(url);
        String path = pathOf(url);
        boolean html = contentType != null && contentType.toLowerCase(Locale.ROOT).contains("html");
        int status = response != null ? response.statusCode() : 0;

        checkSensitiveFile(host, url, path, status, body, rr);
        HeaderChecks.Hit basic = HeaderChecks.basicAuth(host, request.headerValue("Authorization"),
                url.regionMatches(true, 0, "https://", 0, 8));
        if (basic != null) {
            add(basic.severity(), basic.type(), basic.key(), url, basic.evidence(), rr);
        }
        if (html && body != null && url.startsWith("https://") && MIXED_CONTENT.matcher(body).find()) {
            add(Finding.Severity.LOW, "Mixed content", "mixed|" + host, url,
                    "http:// sub-resource on https page", rr);
        }
        String location = response != null ? response.headerValue("Location") : null;
        int emitted = 0;

        for (ParsedHttpParameter p : params) {
            if (emitted >= MAX_PER_RESPONSE) {
                break;
            }
            HttpParameterType type = p.type();
            String name = p.name();
            String value = p.value();
            if (name == null) {
                continue;
            }

            // 1. Secret/token exposed in the URL query string.
            if (type == HttpParameterType.URL
                    && (isSensitiveName(name)
                        || (value != null && (JwtDecoder.isJwt(value) || highEntropy(value))))) {
                if (add(Finding.Severity.MEDIUM, "Secret in URL",
                        host + "|" + name, url, "'" + name + "' in URL", rr)) {
                    emitted++;
                }
                continue;
            }

            // 2. Open-redirect candidate: a redirect-class param value echoed into Location on a 3xx.
            if (status >= 300 && status < 400 && location != null && !location.isBlank()
                    && value != null && value.length() >= 4
                    && isRedirectName(name) && location.contains(value)) {
                if (add(Finding.Severity.MEDIUM, "Open redirect (candidate)",
                        host + "|" + path + "|" + name, url, "'" + name + "' → Location", rr)) {
                    emitted++;
                }
                continue;
            }

            // 3. Reflected parameter in an HTML response (manual-XSS test candidate).
            if (html && body != null && value != null && value.length() >= 6
                    && (type == HttpParameterType.URL || type == HttpParameterType.BODY)
                    && distinctive(value) && body.contains(value)) {
                if (add(Finding.Severity.INFO, "Reflected param (XSS?)",
                        host + "|" + path + "|" + name, url, "'" + name + "' reflected", rr)) {
                    emitted++;
                }
            }
        }
    }

    /**
     * Flags config/credential/backup files that were actually served (2xx). 0.68.0: a path covered by
     * {@code exposed-paths.json} is reported only when the body looks like that file; any other sensitive or
     * backup path is skipped when the body is the host's HTML shell / catch-all response (soft 404).
     */
    private void checkSensitiveFile(String host, String url, String path, int status, String body,
                                    HttpRequestResponse rr) {
        if (status < 200 || status >= 300 || path == null || path.isEmpty()) {
            return;
        }
        boolean sensitive = SENSITIVE_FILE.matcher(path).find();
        boolean backup = !sensitive && BACKUP_FILE.matcher(path).find();
        ExposedPaths.Rule rule = ExposedPaths.ruleFor(path);
        if (rule == null && !sensitive && !backup) {
            return;
        }
        boolean repeated = body != null && !body.isEmpty() && catchAll.seenElsewhere(host, path, body);
        if (rule != null) {
            ExposedPaths.Verdict v = ExposedPaths.judge(path, body, repeated);
            if (v.report()) {
                String evidence = "served: " + path + " (" + v.reason() + ")";
                if (rule.note() != null && !rule.note().isBlank()) {
                    evidence = evidence + "  |  Try: " + rule.note();
                }
                add(rule.severity(), rule.type(), "file|" + url, url, evidence, rr);
            }
            return;
        }
        if (body != null && ExposedPaths.softNotFound(body, repeated)) {
            return;
        }
        if (sensitive) {
            add(Finding.Severity.HIGH, "Exposed sensitive file", "file|" + url, url,
                    "served: " + path, rr);
        } else if (BACKUP_FILE.matcher(path).find()) {
            add(Finding.Severity.MEDIUM, "Exposed backup file", "backup|" + url, url,
                    "served: " + path, rr);
        }
    }

    // ---- classification helpers -----------------------------------------

    private static boolean isSensitiveName(String name) {
        return ParameterClassifier.classifyCached(name).contains("Secret/Token");
    }

    private static boolean isRedirectName(String name) {
        return ParameterClassifier.classifyCached(name).contains("Redirect/SSRF");
    }

    /**
     * True for a longish, mixed-charset, high-entropy value — the kind of opaque token you don't
     * want travelling in a URL. Deliberately conservative to avoid flagging ordinary query values.
     */
    private static boolean highEntropy(String v) {
        if (v.length() < 20) {
            return false;
        }
        boolean hasLetter = false;
        boolean hasDigit = false;
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (Character.isLetter(c)) {
                hasLetter = true;
            } else if (Character.isDigit(c)) {
                hasDigit = true;
            }
        }
        return hasLetter && hasDigit && shannon(v) >= 3.5;
    }

    /** Shannon entropy in bits/char. */
    private static double shannon(String s) {
        int[] freq = new int[128];
        int counted = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 128) {
                freq[c]++;
                counted++;
            }
        }
        if (counted == 0) {
            return 0;
        }
        double h = 0;
        for (int f : freq) {
            if (f > 0) {
                double pr = (double) f / counted;
                h -= pr * (Math.log(pr) / Math.log(2));
            }
        }
        return h;
    }

    /**
     * A value distinctive enough that finding it verbatim in a response likely means the input was
     * echoed (rather than a coincidental common word): contains a markup-relevant special char, or
     * is a longer mixed string.
     */
    private static boolean distinctive(String v) {
        for (int i = 0; i < v.length(); i++) {
            if ("<>\"'();{}=".indexOf(v.charAt(i)) >= 0) {
                return true;
            }
        }
        return v.length() >= 10 && v.chars().anyMatch(c -> !Character.isLetter(c));
    }

    // ---- shared -----------------------------------------------------------

    private boolean add(Finding.Severity sev, String type, String key, String url, String evidence,
                        HttpRequestResponse rr) {
        Finding f = new Finding(type, sev, key, url, evidence, false);
        f.setMessages(rr);
        return store.recordFinding(f);
    }

    private static String pathOf(String url) {
        try {
            String p = URI.create(url).getPath();
            return p == null ? "" : p;
        } catch (RuntimeException e) {
            return "";
        }
    }
}
