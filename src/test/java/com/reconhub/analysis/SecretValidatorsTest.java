package com.reconhub.analysis;

import com.reconhub.core.DataStore;
import com.reconhub.model.Finding;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@link SecretValidators} and the validated {@code secrets.json} rules (0.68.0). All values are fakes. */
class SecretValidatorsTest {

    private static final PatternRegistry REGISTRY = PatternRegistry.load();

    private static String b64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.ISO_8859_1));
    }

    /** Names of the secret findings the real scanner records for {@code body}. */
    private static List<String> scan(String body) {
        DataStore store = new DataStore();
        new SecretScanner(store, REGISTRY.secretRules(), true).scan(body, "https://h.example/app.js", null);
        return store.snapshotFindings().stream().map(Finding::getType).sorted().collect(Collectors.toList());
    }

    @Test
    void registryLoadsValidatedRulesWithoutErrors() {
        assertTrue(REGISTRY.loadErrors().isEmpty(), REGISTRY.loadErrors().toString());
        long validated = REGISTRY.secretRules().stream().filter(r -> r.validator != null).count();
        assertEquals(4, validated);
    }

    @Test
    void plausiblePassword() {
        assertTrue(SecretValidators.plausiblePassword("S3cure!Pass"));
        assertTrue(SecretValidators.plausiblePassword("hunter22"));
        assertFalse(SecretValidators.plausiblePassword("abcdefgh"));          // one class, no digit/symbol
        assertFalse(SecretValidators.plausiblePassword("Password1"));         // placeholder word
        assertFalse(SecretValidators.plausiblePassword("${DB_PASS}"));        // template
        assertFalse(SecretValidators.plausiblePassword("11111111"));          // all same
        assertFalse(SecretValidators.plausiblePassword("https://x.example")); // URL
        assertFalse(SecretValidators.plausiblePassword("비밀번호123"));         // localized label
        assertFalse(SecretValidators.plausiblePassword("12345"));             // too short
    }

    @Test
    void userPassAndPemDecoding() {
        assertTrue(SecretValidators.accept("base64UserPass", b64("deploy:Tr0ub4dor")));
        assertFalse(SecretValidators.accept("base64UserPass", b64("no colon here")));
        assertFalse(SecretValidators.accept("base64UserPass", "!!!notbase64"));
        String pem = b64("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA");
        assertTrue(SecretValidators.accept("base64PemPrivateKey", pem));
        assertFalse(SecretValidators.accept("base64PemPrivateKey", b64("-----BEGIN CERTIFICATE-----\nMIIDdzCCAl")));
        assertTrue(SecretValidators.accept(null, "anything"));
    }

    @Test
    void hardcodedPasswordKeepsRealValuesOnly() {
        assertEquals(List.of("Hardcoded password"), scan("const cfg = { password: \"Zx9!kq2Lm\" };"));
        assertEquals(List.of("Hardcoded password"), scan("db_pass='r00tAccess#'"));
        assertTrue(scan("<input type=\"password\" placeholder=\"Enter password\">").isEmpty());
        assertTrue(scan("label = { password: \"Password\" }").isEmpty());
        assertTrue(scan("password: \"{{form.password}}\"").isEmpty());
    }

    @Test
    void encodedPrivateKeyBlock() {
        String pem = b64("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC");
        assertEquals(List.of("Encoded private key block"), scan("var k = \"" + pem + "\";"));
        String cert = b64("-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG");
        assertTrue(scan("var c = \"" + cert + "\";").isEmpty());
    }

    @Test
    void npmAndDockerRegistryCredentials() {
        assertEquals(List.of("npm registry auth token"),
                scan("//registry.npmjs.org/:_authToken=a1B2c3D4e5F6g7H8i9J0k"));
        assertEquals(List.of("npm registry basic auth"), scan("_auth = " + b64("ci-bot:N0tReal!pw")));
        assertTrue(scan("_auth = " + b64("just some text without separator")).isEmpty());
        assertEquals(List.of("Docker registry credentials"),
                scan("{\"auths\":{\"ghcr.io\":{\"auth\":\"" + b64("octo:ghp_fake0000") + "\"}}}"));
        assertTrue(scan("{\"auth\":\"" + b64("plainvalue") + "\"}").isEmpty());
    }

    @Test
    void newRuleNamesAreSecrets() {
        for (String n : List.of("Hardcoded password", "Encoded private key block", "npm registry auth token",
                "npm registry basic auth", "Docker registry credentials")) {
            assertEquals(FindingTaxonomy.Category.SECRET, FindingTaxonomy.categoryOf(n), n);
        }
    }
}
