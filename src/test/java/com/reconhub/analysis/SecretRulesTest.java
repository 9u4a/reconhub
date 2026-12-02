package com.reconhub.analysis;

import com.reconhub.model.Finding;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * {@code secrets.json}: current vendor token formats are detected under the intended rule name and
 * severity, and look-alikes are not. Every token below is a synthetic, format-only fake.
 */
class SecretRulesTest {

    private static final PatternRegistry REGISTRY = PatternRegistry.load();

    /** The first secretRule (file order) that matches {@code body}, or null. */
    private static PatternRegistry.SecretRule firstMatch(String body) {
        for (PatternRegistry.SecretRule r : REGISTRY.secretRules()) {
            if (r.pattern.matcher(body).find()) {
                return r;
            }
        }
        return null;
    }

    private static String repeat(String s, int n) {
        return s.repeat(n);
    }

    private static void assertRule(String body, String name, Finding.Severity severity) {
        PatternRegistry.SecretRule r = firstMatch(body);
        assertNotNull(r, "no rule matched: " + body);
        assertEquals(name, r.name, "wrong rule for: " + body);
        assertEquals(severity, r.severity, "wrong severity for: " + body);
    }

    @Test
    void openAiProjectServiceAndAdminKeys() {
        String tail = repeat("aB3dE5fG7h", 6);   // 60 chars
        assertRule("key=\"sk-proj-" + tail + "\"", "OpenAI API Key", Finding.Severity.HIGH);
        assertRule("sk-svcacct-" + tail, "OpenAI API Key", Finding.Severity.HIGH);
        assertRule("sk-admin-" + tail, "OpenAI API Key", Finding.Severity.HIGH);
        // legacy format still detected
        assertRule("sk-" + repeat("A", 20) + "T3BlbkFJ" + repeat("B", 20), "OpenAI API Key",
                Finding.Severity.HIGH);
    }

    @Test
    void anthropicXaiHuggingFaceGoogleOauth() {
        assertRule("sk-ant-api03-" + repeat("Ab3_-", 19) + "AA", "Anthropic API Key", Finding.Severity.HIGH);
        assertRule("xai-" + repeat("Ab3dE", 16), "xAI API Key", Finding.Severity.HIGH);
        assertRule("hf_" + repeat("AbCdEfGhIj", 3) + "Klmn", "Hugging Face Token", Finding.Severity.HIGH);
        assertRule("Authorization: Bearer ya29." + repeat("a0B_-", 20), "Google OAuth Access Token",
                Finding.Severity.MEDIUM);
    }

    @Test
    void stripeLiveIsHighTestIsLow() {
        String tail = repeat("aB3dE5fG7h", 3);
        assertRule("sk_live_" + tail, "Stripe Secret Key", Finding.Severity.HIGH);
        assertRule("rk_live_" + tail, "Stripe Secret Key", Finding.Severity.HIGH);
        assertRule("sk_test_" + tail, "Stripe Test Key", Finding.Severity.LOW);
    }

    @Test
    void privateKeyHeaderVariants() {
        for (String h : new String[]{"RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED ", ""}) {
            assertRule("-----BEGIN " + h + "PRIVATE KEY-----\nMIIB", "Private Key Block", Finding.Severity.HIGH);
        }
        assertRule("-----BEGIN PGP PRIVATE KEY BLOCK-----", "Private Key Block", Finding.Severity.HIGH);
        assertNull(firstMatch("-----BEGIN PUBLIC KEY-----\nMIIB"), "public key must not match");
        assertNull(firstMatch("-----BEGIN CERTIFICATE-----\nMIIB"), "certificate must not match");
    }

    @Test
    void jwkPrivateKeyEitherMemberOrder() {
        String d = repeat("Ab3_-", 10);
        assertRule("{\"kty\":\"RSA\",\"n\":\"xyz\",\"e\":\"AQAB\",\"d\":\"" + d + "\"}", "JWK Private Key",
                Finding.Severity.HIGH);
        assertRule("{\"d\":\"" + d + "\",\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"a\",\"y\":\"b\"}", "JWK Private Key",
                Finding.Severity.HIGH);
        // public JWK (no "d") is not a secret
        assertNull(firstMatch("{\"kty\":\"RSA\",\"n\":\"xyz\",\"e\":\"AQAB\",\"kid\":\"k1\"}"),
                "public JWK must not match");
    }

    @Test
    void lookAlikesDoNotMatchNewRules() {
        PatternRegistry.SecretRule r = firstMatch("the sk-proj-name variable");
        assertNull(r == null ? null : (r.name.equals("OpenAI API Key") ? r : null), "short sk-proj- word");
        r = firstMatch("class xai-button");
        assertNull(r == null ? null : (r.name.equals("xAI API Key") ? r : null), "short xai- word");
        r = firstMatch("path/hf_small.png");
        assertNull(r == null ? null : (r.name.equals("Hugging Face Token") ? r : null), "short hf_ word");
    }

    @Test
    void newRulesClassifyAsSecret() {
        for (String name : new String[]{"Anthropic API Key", "xAI API Key", "Hugging Face Token",
                "Google OAuth Access Token", "Stripe Test Key", "JWK Private Key"}) {
            assertEquals(FindingTaxonomy.Category.SECRET, FindingTaxonomy.categoryOf(name), name);
        }
    }
}
