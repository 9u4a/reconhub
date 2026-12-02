package com.reconhub.analysis;

import com.reconhub.model.Finding;
import org.junit.jupiter.api.Test;

import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

/** {@link ExposedPaths} (0.68.0): marker-checked served files and soft-404 / catch-all suppression. */
class ExposedPathsTest {

    private static final String SPA = "<!doctype html><html><head><title>Shop</title></head>"
            + "<body><div id=\"root\"></div><script src=\"/main.js\"></script></body></html>";

    private static ExposedPaths.Verdict judge(String path, String body) {
        return ExposedPaths.judge(path, body, false);
    }

    @Test
    void rulesLoad() {
        assertTrue(ExposedPaths.loadErrors.isEmpty(), ExposedPaths.loadErrors.toString());
        assertTrue(ExposedPaths.rules().size() >= 20);
    }

    @Test
    void realFilesAreReported() {
        ExposedPaths.Verdict env = judge("/.env", "APP_KEY=base64:abc\nDB_PASSWORD=x\n");
        assertTrue(env.report());
        assertEquals("Exposed file: Environment file", env.rule().type());
        assertEquals(Finding.Severity.HIGH, env.rule().severity());
        assertTrue(judge("/.env.production", "export API_URL=https://x\n").report());
        assertTrue(judge("/repo/.git/config", "[core]\n\trepositoryformatversion = 0\n").report());
        assertTrue(judge("/.git/HEAD", "ref: refs/heads/main\n").report());
        assertTrue(judge("/.htpasswd", "admin:$apr1$abc$def\n").report());
        assertTrue(judge("/actuator/env", "{\"activeProfiles\":[\"prod\"],\"propertySources\":[]}").report());
        assertTrue(judge("/backup/db.sql", "-- MySQL dump 10.13\nCREATE TABLE users (id int);").report());
        assertTrue(judge("/.bash_history", "mysql -uroot -psecret\n").report());
        assertTrue(judge("/phpinfo.php", "<html><head><title>phpinfo()</title></head><body>PHP Version 8.2.1").report());
        assertTrue(judge("/logs/app.log", "2026-01-02 10:11:12 ERROR something failed\n").report());
    }

    @Test
    void spaShellAndWrongContentAreNotReported() {
        assertFalse(judge("/.env", SPA).report());
        assertFalse(judge("/.git/config", SPA).report());
        assertFalse(judge("/.git/config", "Not Found").report());
        assertFalse(judge("/actuator/env", "{\"status\":\"UP\"}").report());
        assertFalse(judge("/phpinfo.php", SPA).report());               // html allowed, but no marker
        assertFalse(judge("/.bash_history", SPA).report());
        assertFalse(ExposedPaths.judge("/.bash_history", "{\"error\":\"not found\"}", true).report());
        assertFalse(judge("/.env", "").report());
    }

    @Test
    void ruleForOnlyMatchesIntendedPaths() {
        assertNull(ExposedPaths.ruleFor("/environment"));
        assertNull(ExposedPaths.ruleFor("/api/changelog"));
        assertNull(ExposedPaths.ruleFor("/static/app.js"));
        assertNotNull(ExposedPaths.ruleFor("/wp-config.php.bak"));
        assertNotNull(ExposedPaths.ruleFor("/.vscode/sftp.json"));
        assertNotNull(ExposedPaths.ruleFor("/actuator/heapdump"));
    }

    @Test
    void catchAllDetectsSameBodyOnDifferentPaths() {
        ExposedPaths.CatchAll c = new ExposedPaths.CatchAll();
        String nf = "{\"error\":\"not found\",\"requestId\":\"1234\",\"ts\":1700000000}";
        assertFalse(c.seenElsewhere("h", "/.bash_history", nf));
        assertFalse(c.seenElsewhere("h", "/.bash_history", nf));     // same path again is not a catch-all
        assertTrue(c.seenElsewhere("h", "/db.bak",
                "{\"error\":\"not found\",\"requestId\":\"98765\",\"ts\":1700000042}"));   // digits folded
        assertFalse(c.seenElsewhere("other", "/db.bak", nf));        // per host
        assertTrue(ExposedPaths.softNotFound(SPA, false));
        assertFalse(ExposedPaths.softNotFound("plain text", false));
    }

    @Test
    void newTypesAreInfoLeak() {
        for (ExposedPaths.Rule r : ExposedPaths.rules()) {
            assertEquals(FindingTaxonomy.Category.INFO_LEAK, FindingTaxonomy.categoryOf(r.type()), r.type());
            assertNotNull(r.note(), r.name());
        }
    }

    @Test
    void markersAndPathsStayBounded() {
        String adversarial = "a".repeat(50_000) + "=" + "/".repeat(20_000) + "\n".repeat(10_000);
        assertTimeoutPreemptively(java.time.Duration.ofMillis(2000), () -> {
            for (ExposedPaths.Rule r : ExposedPaths.rules()) {
                r.path().matcher(adversarial).find();
                for (Pattern m : r.markers()) {
                    m.matcher(adversarial).find();
                }
            }
        });
    }
}
