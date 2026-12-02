package com.reconhub.analysis;

import com.reconhub.model.Finding;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Header verdicts behind MisconfigInspector / RequestInspector / TechFingerprinter. */
class HeaderChecksTest {

    private static Set<String> types(List<HeaderChecks.Hit> hits) {
        return hits.stream().map(HeaderChecks.Hit::type).collect(Collectors.toSet());
    }

    private static HeaderChecks.Hit ofType(List<HeaderChecks.Hit> hits, String type) {
        return hits.stream().filter(h -> h.type().equals(type)).findFirst().orElse(null);
    }

    @Test
    void debugHeadersAreReportedOncePerName() {
        List<HeaderChecks.Hit> hits = HeaderChecks.debugHeaders("h", List.of(
                Map.entry("X-Debug-Token", "a1b2c3"), Map.entry("x-debug-token-link", "https://h/_profiler/a1b2c3"),
                Map.entry("X-Debug-Token", "dup"), Map.entry("Content-Type", "text/html")));
        assertEquals(2, hits.size());
        assertEquals(Finding.Severity.MEDIUM, hits.get(0).severity());
        assertTrue(hits.get(0).evidence().startsWith("X-Debug-Token: a1b2c3"));
        assertEquals(FindingTaxonomy.Category.INFO_LEAK, FindingTaxonomy.categoryOf(HeaderChecks.DEBUG_HEADER_TYPE));
    }

    @Test
    void versionDisclosureNeedsADigitVersion() {
        List<HeaderChecks.Hit> hits = HeaderChecks.versionDisclosure("h", List.of(
                Map.entry("Server", "Apache/2.4.41 (Ubuntu)"), Map.entry("X-Powered-By", "PHP/8.1.2"),
                Map.entry("X-AspNet-Version", "4.0.30319")));
        assertEquals(3, hits.size());
        assertTrue(HeaderChecks.versionDisclosure("h", List.of(Map.entry("Server", "nginx"),
                Map.entry("X-Powered-By", "Express"))).isEmpty());
        assertEquals(FindingTaxonomy.Category.INFO_LEAK, FindingTaxonomy.categoryOf(HeaderChecks.VERSION_TYPE));
    }

    @Test
    void basicAuthIsHighOverHttpMediumOverHttpsAndNeverEchoesCredentials() {
        String auth = "Basic YWRtaW46aHVudGVyMg==";
        HeaderChecks.Hit http = HeaderChecks.basicAuth("h", auth, false);
        HeaderChecks.Hit https = HeaderChecks.basicAuth("h", auth, true);
        assertEquals(Finding.Severity.HIGH, http.severity());
        assertEquals(Finding.Severity.MEDIUM, https.severity());
        assertFalse(http.evidence().contains("YWRtaW46"));
        assertFalse(https.evidence().contains("YWRtaW46"));
        assertNull(HeaderChecks.basicAuth("h", "Bearer abc", false));
        assertNull(HeaderChecks.basicAuth("h", null, false));
    }

    @Test
    void corsNullOrigin() {
        HeaderChecks.Hit creds = HeaderChecks.corsNullOrigin("null", true);
        assertEquals(Finding.Severity.HIGH, creds.severity());
        assertEquals(Finding.Severity.LOW, HeaderChecks.corsNullOrigin(" NULL ", false).severity());
        assertNull(HeaderChecks.corsNullOrigin("https://a.example", true));
        assertNull(HeaderChecks.corsNullOrigin("*", true));
        assertEquals(FindingTaxonomy.Category.MISCONFIG, FindingTaxonomy.categoryOf(creds.type()));
    }

    @Test
    void cookieSecureOnlyExpectedOverHttps() {
        String sc = "sid=abc; Path=/; HttpOnly; SameSite=Lax";
        assertTrue(types(HeaderChecks.cookieFlags("h", sc, true)).contains("Cookie no Secure"));
        assertTrue(HeaderChecks.cookieFlags("h", sc, false).isEmpty());
    }

    @Test
    void cookieAttributesAreParsedNotSubstringMatched() {
        // the value contains "secure" / "httponly" but the attributes don't
        List<HeaderChecks.Hit> hits = HeaderChecks.cookieFlags("h", "pref=secure_httponly_samesite; Path=/", true);
        assertEquals(Set.of("Cookie no HttpOnly", "Cookie no Secure", "Cookie no SameSite"), types(hits));
        assertTrue(HeaderChecks.cookieFlags("h", "sid=x; secure; HTTPONLY; samesite=strict", true).isEmpty());
    }

    @Test
    void sameSiteNoneIsFlagged() {
        HeaderChecks.Hit none = ofType(HeaderChecks.cookieFlags("h", "sid=x; Secure; HttpOnly; SameSite=None", true),
                HeaderChecks.SAMESITE_NONE_TYPE);
        assertNotNull(none);
        assertFalse(none.evidence().contains("no Secure"));
        HeaderChecks.Hit insecure = ofType(HeaderChecks.cookieFlags("h", "sid=x; HttpOnly; SameSite=None", true),
                HeaderChecks.SAMESITE_NONE_TYPE);
        assertTrue(insecure.evidence().contains("no Secure"));
        assertEquals(FindingTaxonomy.Category.MISCONFIG, FindingTaxonomy.categoryOf(HeaderChecks.SAMESITE_NONE_TYPE));
    }

    @Test
    void analyticsCookiesOnlyGetAnInfoSecureNote() {
        List<HeaderChecks.Hit> ga = HeaderChecks.cookieFlags("h", "_ga=GA1.2.3.4; Path=/", true);
        assertEquals(Set.of("Cookie no Secure"), types(ga));
        assertEquals(Finding.Severity.INFO, ga.get(0).severity());
        assertTrue(HeaderChecks.isAnalyticsCookie("_ga_ABC123"));
        assertTrue(HeaderChecks.isAnalyticsCookie("_gcl_au"));
        assertFalse(HeaderChecks.isAnalyticsCookie("_gateway_session"));
        assertFalse(HeaderChecks.isAnalyticsCookie("session"));
    }

    private static final List<String> WANTED = List.of("Content-Security-Policy", "Strict-Transport-Security",
            "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy");

    private static Set<String> missing(boolean https, String... kv) {
        Map<String, String> m = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (int i = 0; i < kv.length; i += 2) {
            m.put(kv[i], kv[i + 1]);
        }
        return HeaderChecks.missingSecurityHeaders(WANTED, m::get, https);
    }

    @Test
    void hstsOnlyExpectedOverHttps() {
        assertTrue(missing(true).contains("Strict-Transport-Security"));
        assertFalse(missing(false).contains("Strict-Transport-Security"));
    }

    @Test
    void frameAncestorsSatisfiesXFrameOptions() {
        assertFalse(missing(true, "Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
                .contains("X-Frame-Options"));
        assertTrue(missing(true, "Content-Security-Policy", "default-src 'self'").contains("X-Frame-Options"));
    }

    @Test
    void xContentTypeOptionsMustBeNosniff() {
        assertFalse(missing(true, "X-Content-Type-Options", " NoSniff ").contains("X-Content-Type-Options"));
        assertTrue(missing(true, "X-Content-Type-Options", "sniff").contains("X-Content-Type-Options"));
    }

    @Test
    void allPresentMeansNothingMissing() {
        assertTrue(missing(true, "Content-Security-Policy", "frame-ancestors 'self'", "Strict-Transport-Security",
                "max-age=1", "X-Content-Type-Options", "nosniff", "Referrer-Policy", "no-referrer",
                "Permissions-Policy", "camera=()").isEmpty());
    }
}
