package com.reconhub.analysis;

import org.junit.jupiter.api.Test;

import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code interesting.json} / {@code secrets.json} response signatures: real error/listing/IDE pages
 * match the intended rule, and the known false positives (web paths, retina image names) don't.
 */
class ResponseSignatureRulesTest {

    private static final PatternRegistry REGISTRY = PatternRegistry.load();

    private static Pattern rule(String name) {
        for (PatternRegistry.SecretRule r : REGISTRY.signatureRules()) {
            if (r.name.equals(name)) {
                return r.pattern;
            }
        }
        for (PatternRegistry.SecretRule r : REGISTRY.secretRules()) {
            if (r.name.equals(name)) {
                return r.pattern;
            }
        }
        return null;
    }

    private static void hit(String name, String body) {
        Pattern p = rule(name);
        assertNotNull(p, "rule missing: " + name);
        assertTrue(p.matcher(body).find(), name + " should match: " + body);
    }

    private static void miss(String name, String body) {
        Pattern p = rule(name);
        assertNotNull(p, "rule missing: " + name);
        assertFalse(p.matcher(body).find(), name + " should NOT match: " + body);
    }

    @Test
    void sqlErrorCoversMoreEngines() {
        hit("SQL Error", "SQLite3::SQLException: near \"'\": syntax error");
        hit("SQL Error", "SQLSTATE[HY000]: General error: 1 SQLITE_ERROR");
        hit("SQL Error", "[Microsoft][ODBC Driver 17 for SQL Server][SQL Server]Incorrect syntax near");
        hit("SQL Error", "<b>Warning</b>: pg_query(): Query failed: ERROR:  syntax error");
        hit("SQL Error", "PG::SyntaxError: ERROR:  unterminated quoted string");
        hit("SQL Error", "org.postgresql.util.PSQLException: ERROR: syntax error at or near");
        hit("SQL Error", "ORA-01756: quoted string not properly terminated");
        // unchanged existing coverage
        hit("SQL Error", "You have an error in your SQL syntax; check the manual that corresponds to your MySQL");
        // docs/prose mentioning a function name is not an error page
        miss("SQL Error", "Use pg_query to run a statement against the database.");
        miss("SQL Error", "sqlite3 is a lightweight database");
    }

    @Test
    void phpAndPythonFramesAndJavaThreadException() {
        hit("PHP Stack Frame", "#0 /var/www/html/lib/db.php(42): Database->query('SELECT')");
        hit("PHP Stack Frame", "#12 C:\\inetpub\\site\\index.php(7): {main}");
        miss("PHP Stack Frame", "Item #3 costs $5 (see /help.php)");
        hit("Python Traceback", "  File \"/srv/app/views.py\", line 88, in handler\n");
        miss("Python Traceback", "File \"report.pdf\" was uploaded");
        hit("Java Exception", "Exception in thread \"main\" java.lang.IllegalStateException");
    }

    @Test
    void directoryListingParentDirectoryLink() {
        hit("Directory Listing", "<pre><a href=\"/\">Parent Directory</a>  -</pre>");
        hit("Directory Listing", "<title>Index of /backup</title>");
    }

    @Test
    void internalPathNoLongerFlagsWebAppPaths() {
        miss("Internal Path Disclosure", "<script src=\"/app/main.js\"></script>");
        miss("Internal Path Disclosure", "fetch('/app/api/users')");
        hit("Internal Path Disclosure", "failed to open /var/www/html/config.php");
        hit("Internal Path Disclosure", "at C:\\Users\\builder\\src\\Program.cs:line 12");
        hit("Internal Path Disclosure", "loaded /opt/tomcat9/conf/server.xml");
    }

    @Test
    void graphqlIdeExposed() {
        hit("GraphQL IDE exposed", "<title>GraphiQL</title>");
        hit("GraphQL IDE exposed", "<script src=\"https://cdn.example/graphiql.min.js\"></script>");
        hit("GraphQL IDE exposed", "<title>GraphQL Playground</title>");
        miss("GraphQL IDE exposed", "{\"data\":{\"__typename\":\"Query\"}}");
    }

    @Test
    void emailSkipsRetinaAndAssetNames() {
        miss("Email Address", "<img src=\"/img/logo@2x.png\">");
        miss("Email Address", "background:url(icon@3x.webp)");
        miss("Email Address", "import x from 'pkg@scope.js'");
        hit("Email Address", "contact: security@example.com");
        hit("Email Address", "admin@corp.co.kr");
    }
}
