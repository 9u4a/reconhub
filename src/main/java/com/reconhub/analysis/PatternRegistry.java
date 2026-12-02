package com.reconhub.analysis;

import com.google.gson.Gson;
import com.reconhub.model.Finding;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Loads and compiles the regex rule sets from {@code resources/patterns/*.json} once at startup.
 * All compiled {@link Pattern}s are reused across the whole run (compile-once).
 */
public final class PatternRegistry {

    // ---- Compiled rule types --------------------------------------------

    public static final class SecretRule {
        public final String name;
        public final Finding.Severity severity;
        public final Pattern pattern;
        /** Optional "how to use/test this" hint appended to the finding's evidence (0.53.0). Null for
         * rules that don't carry one (secrets/signatures/response-authz). */
        public final String note;
        /** JS deep-analysis rules only (0.58.0): true when a match names a concrete target (a key, a host,
         * a bucket) and so is a Lead recorded as a Finding; false = a per-file note on the JS asset. */
        public final boolean lead;
        /** Optional {@link SecretValidators} check a match must pass (0.68.0); null = regex only. */
        public final String validator;

        SecretRule(String name, Finding.Severity severity, Pattern pattern) {
            this(name, severity, pattern, null);
        }

        SecretRule(String name, Finding.Severity severity, Pattern pattern, String note) {
            this(name, severity, pattern, note, false);
        }

        SecretRule(String name, Finding.Severity severity, Pattern pattern, String note, boolean lead) {
            this(name, severity, pattern, note, lead, null);
        }

        SecretRule(String name, Finding.Severity severity, Pattern pattern, String note, boolean lead,
                   String validator) {
            this.name = name;
            this.severity = severity;
            this.pattern = pattern;
            this.note = note;
            this.lead = lead;
            this.validator = validator;
        }
    }

    public static final class JsLinkRule {
        public final String name;
        public final Pattern pattern;

        JsLinkRule(String name, Pattern pattern) {
            this.name = name;
            this.pattern = pattern;
        }
    }

    /** A DOM-XSS-style source (attacker-controllable input) for {@code JsStructuralAnalyzer} (0.52.0). */
    public static final class JsSource {
        public final String name;
        public final Pattern pattern;
        public final String inject;   // how an analyst controls this source, for the test hint
        /** Optional (0.55.0): the source only counts when this also appears somewhere in the same body
         * -- e.g. {@code e.data} is only postMessage input when a {@code message} listener exists, not
         * any {@code .data} property in React/axios code. Null = no requirement. */
        public final Pattern anchor;

        JsSource(String name, Pattern pattern, String inject) {
            this(name, pattern, inject, null);
        }

        JsSource(String name, Pattern pattern, String inject, Pattern anchor) {
            this.name = name;
            this.pattern = pattern;
            this.inject = inject;
            this.anchor = anchor;
        }
    }

    /** An anchor→target pairing for {@code JsStructuralAnalyzer} (0.53.0, structural since 0.58.0): find
     * {@code anchor} (a piece of logic) and the {@code target} (a concrete value, group 1 if present) it is
     * structurally linked to -- see {@link Link}. */
    public static final class JsPair {
        /** How a target must relate to the anchor to count. */
        public enum Link {
            /** The target is used inside the code the anchor guards (if-branch, && / ?: operand, the call
             * it wraps or is an argument of, or the object literal it sits in). */
            GUARD,
            /** The target literal is passed into the anchor's call, directly or via a same-scope variable. */
            ARGUMENT
        }

        public final String name;
        public final Finding.Severity severity;
        public final Pattern anchor;
        public final Pattern target;
        public final String note;
        public final Link link;

        JsPair(String name, Finding.Severity severity, Pattern anchor, Pattern target, String note) {
            this(name, severity, anchor, target, note, Link.GUARD);
        }

        JsPair(String name, Finding.Severity severity, Pattern anchor, Pattern target, String note, Link link) {
            this.name = name;
            this.severity = severity;
            this.anchor = anchor;
            this.target = target;
            this.note = note;
            this.link = link == null ? Link.GUARD : link;
        }
    }

    /** A dangerous sink for {@code JsStructuralAnalyzer}; since 0.58.0 even {@code always} sinks (eval, ...)
     * need a provable source to be a Lead -- without one they become a per-file note. */
    public static final class JsSink {
        public final String name;
        public final Pattern pattern;
        public final Finding.Severity severity;
        public final String test;     // how to confirm by hand, for the finding's evidence
        public final boolean always;

        JsSink(String name, Pattern pattern, Finding.Severity severity, String test, boolean always) {
            this.name = name;
            this.pattern = pattern;
            this.severity = severity;
            this.test = test;
            this.always = always;
        }
    }

    public static final class TechRule {
        public final String source;   // header | cookie | body
        public final String header;   // for source == header
        public final Pattern match;
        public final String tech;     // may contain $1 backreference

        TechRule(String source, String header, Pattern match, String tech) {
            this.source = source;
            this.header = header;
            this.match = match;
            this.tech = tech;
        }
    }

    private final List<SecretRule> secretRules = new ArrayList<>();
    private final List<SecretRule> signatureRules = new ArrayList<>();   // interesting-response signatures
    private final List<SecretRule> authzRules = new ArrayList<>();       // authorization/privilege values
    // JS-only deep-analysis rules (0.47.0): crypto/authz/sink/config locators, scanned against JS bodies
    // in JsAnalyzer. Loaded from four files but exposed as one list -- each rule carries its own
    // name/severity, and FindingTaxonomy derives the category from the name.
    private final List<SecretRule> jsFindingRules = new ArrayList<>();
    private final List<JsSource> jsSources = new ArrayList<>();
    private final List<JsSink> jsSinks = new ArrayList<>();
    private final List<JsPair> jsPairs = new ArrayList<>();
    private final List<JsLinkRule> jsLinkRules = new ArrayList<>();
    // Sensitive-route rules (0.55.0), matched against each link JsAnalyzer extracts (not the body).
    private final List<SecretRule> jsRouteRules = new ArrayList<>();
    // Hidden-parameter extractors (0.56.0): group 1 = a parameter name referenced in app JS.
    private final List<JsLinkRule> jsParamRules = new ArrayList<>();
    private Pattern jsParamInteresting;   // null when js-params.json is missing/invalid
    // Request/response lead rules (0.57.0, leads.json). Never null; its patterns may be.
    private final LeadRules leadRules = new LeadRules();
    private final List<TechRule> techRules = new ArrayList<>();
    private final List<String> securityHeaders = new ArrayList<>();
    private final List<String> loadErrors = new ArrayList<>();

    public List<SecretRule> secretRules() { return secretRules; }
    public List<SecretRule> signatureRules() { return signatureRules; }
    public List<SecretRule> authzRules() { return authzRules; }
    public List<SecretRule> jsFindingRules() { return jsFindingRules; }
    /** The JS deep-analysis rules whose matches are Leads (recorded as Findings). */
    public List<SecretRule> jsLeadRules() { return jsFindingRules.stream().filter(r -> r.lead).toList(); }
    /** The JS deep-analysis rules whose matches are per-file notes only. */
    public List<SecretRule> jsNoteRules() { return jsFindingRules.stream().filter(r -> !r.lead).toList(); }
    public List<JsSource> jsSources() { return jsSources; }
    public List<JsSink> jsSinks() { return jsSinks; }
    public List<JsPair> jsPairs() { return jsPairs; }
    public List<JsLinkRule> jsLinkRules() { return jsLinkRules; }
    public List<SecretRule> jsRouteRules() { return jsRouteRules; }
    public List<JsLinkRule> jsParamRules() { return jsParamRules; }
    public Pattern jsParamInteresting() { return jsParamInteresting; }
    public LeadRules leadRules() { return leadRules; }
    public List<TechRule> techRules() { return techRules; }
    public List<String> securityHeaders() { return securityHeaders; }
    public List<String> loadErrors() { return loadErrors; }

    /** Loads all pattern files from the classpath; collects (never throws) per-rule errors. */
    public static PatternRegistry load() {
        PatternRegistry r = new PatternRegistry();
        Gson gson = new Gson();
        r.loadSecrets(gson);
        r.loadSignatures(gson);
        r.loadAuthz(gson);
        r.loadJsFindings(gson);
        r.loadJsFlow(gson);
        r.loadJsPairs(gson);
        r.loadJsLinks(gson);
        r.loadJsRoutes(gson);
        r.loadJsParams(gson);
        r.loadLeads(gson);
        r.loadTech(gson);
        return r;
    }

    /** leads.json (0.57.0). Name patterns are whole-name, case-insensitive; a pattern is null when the file
     * or that entry is missing/invalid (callers then skip that check). authFlows are found in the path. */
    public static final class LeadRules {
        public Pattern csrfTokenNames;
        public Pattern csrfHeaders;
        public Pattern rateLimitHeaders;
        public Pattern privilegedFields;
        public Pattern sensitiveFields;
        public final List<SecretRule> authFlows = new ArrayList<>();

        /** All compiled patterns, for the ReDoS test. */
        public List<Pattern> patterns() {
            List<Pattern> out = new ArrayList<>();
            for (Pattern p : new Pattern[]{csrfTokenNames, csrfHeaders, rateLimitHeaders, privilegedFields,
                    sensitiveFields}) {
                if (p != null) {
                    out.add(p);
                }
            }
            for (SecretRule r : authFlows) {
                out.add(r.pattern);
            }
            return out;
        }

        static boolean whole(Pattern p, String name) {
            return p != null && name != null && p.matcher(name).matches();
        }
    }

    // ---- JSON DTOs ------------------------------------------------------

    private static final class SecretsFile {
        List<Raw> patterns;
        static final class Raw { String name; String severity; String regex; String note; boolean lead; String validator; }
    }

    private static final class JsFile {
        List<Raw> patterns;
        static final class Raw { String name; String regex; }
    }

    private static final class JsParamFile {
        String interesting;
        List<JsFile.Raw> patterns;
    }

    private static final class LeadsFile {
        String csrfTokenNames;
        String csrfHeaders;
        String rateLimitHeaders;
        String privilegedFields;
        String sensitiveFields;
        List<SecretsFile.Raw> authFlows;
    }

    private static final class TechFile {
        List<String> securityHeaders;
        List<Raw> rules;
        static final class Raw { String source; String header; String match; String tech; }
    }

    private static final class FlowFile {
        List<Source> sources;
        List<Sink> sinks;
        static final class Source { String name; String regex; String inject; String anchor; }
        static final class Sink { String name; String regex; String severity; String test; boolean always; }
    }

    private static final class PairsFile {
        List<Raw> pairs;
        static final class Raw { String name; String severity; String anchor; String target; String note; String link; }
    }

    // ---- Loading --------------------------------------------------------

    private void loadSecrets(Gson gson) {
        SecretsFile f = read(gson, "/patterns/secrets.json", SecretsFile.class);
        if (f == null || f.patterns == null) {
            return;
        }
        for (SecretsFile.Raw raw : f.patterns) {
            try {
                Finding.Severity sev = parseSeverity(raw.severity);
                if (raw.validator != null && !SecretValidators.NAMES.contains(raw.validator)) {
                    loadErrors.add("secrets[" + raw.name + "]: unknown validator " + raw.validator);
                    continue;
                }
                secretRules.add(new SecretRule(raw.name, sev, Pattern.compile(raw.regex), null, false, raw.validator));
            } catch (PatternSyntaxException e) {
                loadErrors.add("secrets[" + raw.name + "]: " + e.getMessage());
            }
        }
    }

    private void loadSignatures(Gson gson) {
        SecretsFile f = read(gson, "/patterns/interesting.json", SecretsFile.class);
        if (f == null || f.patterns == null) {
            return;
        }
        for (SecretsFile.Raw raw : f.patterns) {
            try {
                Finding.Severity sev = parseSeverity(raw.severity);
                signatureRules.add(new SecretRule(raw.name, sev, Pattern.compile(raw.regex)));
            } catch (PatternSyntaxException e) {
                loadErrors.add("interesting[" + raw.name + "]: " + e.getMessage());
            }
        }
    }

    private void loadAuthz(Gson gson) {
        SecretsFile f = read(gson, "/patterns/authz.json", SecretsFile.class);
        if (f == null || f.patterns == null) {
            return;
        }
        for (SecretsFile.Raw raw : f.patterns) {
            try {
                Finding.Severity sev = parseSeverity(raw.severity);
                authzRules.add(new SecretRule(raw.name, sev, Pattern.compile(raw.regex)));
            } catch (PatternSyntaxException e) {
                loadErrors.add("authz[" + raw.name + "]: " + e.getMessage());
            }
        }
    }

    private void loadJsFindings(Gson gson) {
        // Four files, one combined list -- each rule self-describes via name/severity.
        for (String path : new String[]{"/patterns/js-crypto.json", "/patterns/js-authz.json",
                "/patterns/js-config.json", "/patterns/js-api-calls.json"}) {
            SecretsFile f = read(gson, path, SecretsFile.class);
            if (f == null || f.patterns == null) {
                continue;
            }
            for (SecretsFile.Raw raw : f.patterns) {
                try {
                    jsFindingRules.add(new SecretRule(raw.name, parseSeverity(raw.severity),
                            Pattern.compile(raw.regex), raw.note, raw.lead));
                } catch (PatternSyntaxException e) {
                    loadErrors.add(path + "[" + raw.name + "]: " + e.getMessage());
                }
            }
        }
    }

    private void loadJsFlow(Gson gson) {
        FlowFile f = read(gson, "/patterns/js-flow.json", FlowFile.class);
        if (f == null) {
            return;
        }
        if (f.sources != null) {
            for (FlowFile.Source s : f.sources) {
                try {
                    jsSources.add(new JsSource(s.name, Pattern.compile(s.regex), s.inject,
                            s.anchor == null ? null : Pattern.compile(s.anchor)));
                } catch (PatternSyntaxException e) {
                    loadErrors.add("js-flow source[" + s.name + "]: " + e.getMessage());
                }
            }
        }
        if (f.sinks != null) {
            for (FlowFile.Sink s : f.sinks) {
                try {
                    jsSinks.add(new JsSink(s.name, Pattern.compile(s.regex),
                            parseSeverity(s.severity), s.test, s.always));
                } catch (PatternSyntaxException e) {
                    loadErrors.add("js-flow sink[" + s.name + "]: " + e.getMessage());
                }
            }
        }
    }

    private void loadJsPairs(Gson gson) {
        PairsFile f = read(gson, "/patterns/js-pairs.json", PairsFile.class);
        if (f == null || f.pairs == null) {
            return;
        }
        for (PairsFile.Raw raw : f.pairs) {
            try {
                JsPair.Link link = "argument".equalsIgnoreCase(raw.link) ? JsPair.Link.ARGUMENT : JsPair.Link.GUARD;
                jsPairs.add(new JsPair(raw.name, parseSeverity(raw.severity),
                        Pattern.compile(raw.anchor), Pattern.compile(raw.target), raw.note, link));
            } catch (PatternSyntaxException e) {
                loadErrors.add("js-pairs[" + raw.name + "]: " + e.getMessage());
            }
        }
    }

    private void loadJsLinks(Gson gson) {
        JsFile f = read(gson, "/patterns/js-endpoints.json", JsFile.class);
        if (f == null || f.patterns == null) {
            return;
        }
        for (JsFile.Raw raw : f.patterns) {
            try {
                jsLinkRules.add(new JsLinkRule(raw.name, Pattern.compile(raw.regex)));
            } catch (PatternSyntaxException e) {
                loadErrors.add("js-endpoints[" + raw.name + "]: " + e.getMessage());
            }
        }
    }

    private void loadJsRoutes(Gson gson) {
        SecretsFile f = read(gson, "/patterns/js-routes.json", SecretsFile.class);
        if (f == null || f.patterns == null) {
            return;
        }
        for (SecretsFile.Raw raw : f.patterns) {
            try {
                jsRouteRules.add(new SecretRule(raw.name, parseSeverity(raw.severity),
                        Pattern.compile(raw.regex, Pattern.CASE_INSENSITIVE), raw.note));
            } catch (PatternSyntaxException e) {
                loadErrors.add("js-routes[" + raw.name + "]: " + e.getMessage());
            }
        }
    }

    private void loadJsParams(Gson gson) {
        JsParamFile f = read(gson, "/patterns/js-params.json", JsParamFile.class);
        if (f == null) {
            return;
        }
        if (f.interesting != null) {
            try {
                jsParamInteresting = Pattern.compile(f.interesting, Pattern.CASE_INSENSITIVE);
            } catch (PatternSyntaxException e) {
                loadErrors.add("js-params[interesting]: " + e.getMessage());
            }
        }
        if (f.patterns == null) {
            return;
        }
        for (JsFile.Raw raw : f.patterns) {
            try {
                jsParamRules.add(new JsLinkRule(raw.name, Pattern.compile(raw.regex)));
            } catch (PatternSyntaxException e) {
                loadErrors.add("js-params[" + raw.name + "]: " + e.getMessage());
            }
        }
    }

    private void loadLeads(Gson gson) {
        LeadsFile f = read(gson, "/patterns/leads.json", LeadsFile.class);
        if (f == null) {
            return;
        }
        leadRules.csrfTokenNames = leadPattern("csrfTokenNames", f.csrfTokenNames);
        leadRules.csrfHeaders = leadPattern("csrfHeaders", f.csrfHeaders);
        leadRules.rateLimitHeaders = leadPattern("rateLimitHeaders", f.rateLimitHeaders);
        leadRules.privilegedFields = leadPattern("privilegedFields", f.privilegedFields);
        leadRules.sensitiveFields = leadPattern("sensitiveFields", f.sensitiveFields);
        if (f.authFlows == null) {
            return;
        }
        for (SecretsFile.Raw raw : f.authFlows) {
            try {
                leadRules.authFlows.add(new SecretRule(raw.name, Finding.Severity.INFO,
                        Pattern.compile(raw.regex, Pattern.CASE_INSENSITIVE), raw.note));
            } catch (PatternSyntaxException e) {
                loadErrors.add("leads[" + raw.name + "]: " + e.getMessage());
            }
        }
    }

    private Pattern leadPattern(String name, String regex) {
        if (regex == null) {
            return null;
        }
        try {
            return Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
        } catch (PatternSyntaxException e) {
            loadErrors.add("leads[" + name + "]: " + e.getMessage());
            return null;
        }
    }

    private void loadTech(Gson gson) {
        TechFile f = read(gson, "/patterns/tech-signatures.json", TechFile.class);
        if (f == null) {
            return;
        }
        if (f.securityHeaders != null) {
            securityHeaders.addAll(f.securityHeaders);
        }
        if (f.rules == null) {
            return;
        }
        for (TechFile.Raw raw : f.rules) {
            try {
                String regex = raw.match == null ? ".*" : raw.match;
                techRules.add(new TechRule(raw.source, raw.header, Pattern.compile(regex), raw.tech));
            } catch (PatternSyntaxException e) {
                loadErrors.add("tech[" + raw.tech + "]: " + e.getMessage());
            }
        }
    }

    private <T> T read(Gson gson, String resourcePath, Class<T> type) {
        try (InputStream in = PatternRegistry.class.getResourceAsStream(resourcePath)) {
            if (in == null) {
                loadErrors.add("resource not found: " + resourcePath);
                return null;
            }
            return gson.fromJson(new InputStreamReader(in, StandardCharsets.UTF_8), type);
        } catch (Exception e) {
            loadErrors.add(resourcePath + ": " + e.getMessage());
            return null;
        }
    }

    private static Finding.Severity parseSeverity(String s) {
        if (s == null) {
            return Finding.Severity.INFO;
        }
        try {
            return Finding.Severity.valueOf(s.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            return Finding.Severity.INFO;
        }
    }
}
