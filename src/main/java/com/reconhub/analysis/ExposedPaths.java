package com.reconhub.analysis;

import com.google.gson.Gson;
import com.reconhub.model.Finding;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Served-file checks (0.68.0): a 2xx response for a sensitive path counts only when its body looks like
 * that file ({@code patterns/exposed-paths.json} markers), and an SPA catch-all / soft-404 body (the HTML
 * shell, or the same body already returned for another sensitive path on the host) is skipped. Rules and
 * verdicts are pure; {@link CatchAll} is the only state.
 */
public final class ExposedPaths {

    /** Markers look at this much of the body. */
    static final int MARKER_WINDOW = 64 * 1024;

    public record Rule(String name, Finding.Severity severity, Pattern path, List<Pattern> markers, boolean html,
                       String note) {
        /** Finding type, e.g. {@code "Exposed file: Environment file"}. */
        public String type() {
            return "Exposed file: " + name;
        }
    }

    /** Outcome for one response: the rule whose path matched (null = no rule applies) and whether to report. */
    public record Verdict(Rule rule, boolean report, String reason) {
        static final Verdict NONE = new Verdict(null, false, "no rule");
    }

    private static final List<Rule> RULES = load();

    private ExposedPaths() {
    }

    public static List<Rule> rules() {
        return RULES;
    }

    /** The first rule whose path pattern matches {@code path}, or null. */
    public static Rule ruleFor(String path) {
        if (path == null || path.isEmpty()) {
            return null;
        }
        for (Rule r : RULES) {
            if (r.path().matcher(path).find()) {
                return r;
            }
        }
        return null;
    }

    /**
     * Verdict for a 2xx {@code body} served at {@code path}. {@code catchAll} is true when the body is the
     * host's soft-404 response (see {@link CatchAll}).
     */
    public static Verdict judge(String path, String body, boolean catchAll) {
        Rule r = ruleFor(path);
        if (r == null) {
            return Verdict.NONE;
        }
        if (body == null || body.isBlank()) {
            return new Verdict(r, false, "empty body");
        }
        if (!r.html() && HtmlInline.looksLikeHtml(body)) {
            return new Verdict(r, false, "html body (catch-all)");
        }
        if (r.markers().isEmpty()) {
            return catchAll ? new Verdict(r, false, "catch-all body") : new Verdict(r, true, "served");
        }
        String head = body.length() > MARKER_WINDOW ? body.substring(0, MARKER_WINDOW) : body;
        for (Pattern m : r.markers()) {
            if (m.matcher(head).find()) {
                return new Verdict(r, true, "marker " + m.pattern());
            }
        }
        return new Verdict(r, false, "no marker");
    }

    /** True when a body served for a file path is really an HTML page (SPA shell / custom 404). */
    public static boolean softNotFound(String body, boolean catchAll) {
        return catchAll || HtmlInline.looksLikeHtml(body);
    }

    /**
     * Remembers, per host, the body fingerprint of each sensitive-path 2xx response. A fingerprint already
     * seen for a different path on the same host is the host's catch-all response. Bounded; thread-safe.
     */
    public static final class CatchAll {
        private static final int MAX_HOSTS = 256;
        private static final int MAX_PER_HOST = 64;

        private final Map<String, Map<Long, String>> byHost = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Map<Long, String>> e) {
                return size() > MAX_HOSTS;
            }
        };

        /** Records {@code body} for {@code host}/{@code path}; true when the same body was served for another path. */
        public synchronized boolean seenElsewhere(String host, String path, String body) {
            long fp = fingerprint(body);
            Map<Long, String> m = byHost.computeIfAbsent(host == null ? "" : host, h -> new LinkedHashMap<>());
            String first = m.get(fp);
            if (first != null) {
                return !first.equals(path);
            }
            if (m.size() < MAX_PER_HOST) {
                m.put(fp, path);
            }
            return false;
        }

        public synchronized void clear() {
            byHost.clear();
        }
    }

    /** Length plus a hash of the body with digit runs folded, so per-request ids/timestamps don't split it. */
    static long fingerprint(String body) {
        if (body == null) {
            return 0;
        }
        int n = Math.min(body.length(), MARKER_WINDOW);
        long h = 1125899906842597L;
        boolean inDigits = false;
        for (int i = 0; i < n; i++) {
            char c = body.charAt(i);
            if (c >= '0' && c <= '9') {
                if (inDigits) continue;
                inDigits = true;
                c = '#';
            } else {
                inDigits = false;
            }
            h = 31 * h + c;
        }
        return h ^ ((long) (body.length() / 64) << 48);
    }

    // ---- loading ------------------------------------------------------------

    private static final class RulesFile {
        List<Raw> rules;

        static final class Raw {
            String name;
            String severity;
            String path;
            List<String> markers;
            boolean html;
            String note;
        }
    }

    static List<String> loadErrors = new ArrayList<>();

    private static List<Rule> load() {
        List<Rule> out = new ArrayList<>();
        try (InputStream in = ExposedPaths.class.getResourceAsStream("/patterns/exposed-paths.json")) {
            if (in == null) {
                loadErrors.add("exposed-paths.json missing");
                return out;
            }
            RulesFile f = new Gson().fromJson(new InputStreamReader(in, StandardCharsets.UTF_8), RulesFile.class);
            if (f == null || f.rules == null) {
                return out;
            }
            for (RulesFile.Raw r : f.rules) {
                try {
                    List<Pattern> markers = new ArrayList<>();
                    if (r.markers != null) {
                        for (String m : r.markers) {
                            markers.add(Pattern.compile(m));
                        }
                    }
                    Finding.Severity sev = Finding.Severity.valueOf(
                            r.severity == null ? "MEDIUM" : r.severity.toUpperCase(Locale.ROOT));
                    out.add(new Rule(r.name, sev, Pattern.compile(r.path, Pattern.CASE_INSENSITIVE),
                            List.copyOf(markers), r.html, r.note));
                } catch (IllegalArgumentException | NullPointerException e) {
                    loadErrors.add("exposed-paths[" + r.name + "]: " + e.getMessage());
                }
            }
        } catch (Exception e) {
            loadErrors.add("exposed-paths.json: " + e.getMessage());
        }
        return Collections.unmodifiableList(out);
    }
}
