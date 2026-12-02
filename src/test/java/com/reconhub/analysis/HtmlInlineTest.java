package com.reconhub.analysis;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@link HtmlInline} (0.68.0) and the lexer-based {@link JsAnalyzer#extractLinks}. */
class HtmlInlineTest {

    private static final String PAGE = "https://shop.example/account/profile?tab=1";

    @Test
    void inlineScriptsKeepJsAndSkipSrcJsonAndTemplates() {
        String html = "<!doctype html><html><head>"
                + "<script src=\"/static/app.js\"></script>"
                + "<script>var a = fetch('/api/me');</script>"
                + "<SCRIPT type=\"module\">import x from './x.js'; x('/api/orders');</SCRIPT>"
                + "<script type=\"application/json\">{\"k\":\"/api/not-code\"}</script>"
                + "<script type=\"application/ld+json\">{}</script>"
                + "<script type=\"text/template\"><div>{{x}}</div></script>"
                + "<script type='text/javascript; charset=utf-8'>doIt('/api/three')</script>"
                + "</head></html>";
        String js = HtmlInline.scripts(html);
        assertTrue(js.contains("/api/me") && js.contains("/api/orders") && js.contains("/api/three"), js);
        assertFalse(js.contains("not-code"), js);
        assertFalse(js.contains("{{x}}"), js);
        assertEquals("", HtmlInline.scripts("<html><body>no scripts</body></html>"));
    }

    @Test
    void formsResolveActionMethodAndFields() {
        String html = "<html><body>"
                + "<form action=\"/account/update\" method=\"post\">"
                + "<input type=\"text\" name=\"nickname\">"
                + "<input\n type=\"hidden\"\n name=\"isAdmin\" value=\"false\">"
                + "<select name=\"country\"><option>KR</option></select>"
                + "<textarea name=\"bio\"></textarea><button name=\"save\">Save</button>"
                + "<input type=\"submit\">"
                + "</form>"
                + "<form action=\"search\"><input name=\"q\"><input name=\"page\" type=hidden value=1></form>"
                + "<form action=\"javascript:void(0)\"><input name=\"x\"></form>"
                + "<form><input name=\"same\"></form>"
                + "</body></html>";
        List<HtmlInline.Form> forms = HtmlInline.forms(html, PAGE);
        assertEquals(3, forms.size(), forms.toString());

        HtmlInline.Form post = forms.get(0);
        assertEquals("POST", post.method());
        assertEquals("https://shop.example/account/update", post.action());
        assertEquals(List.of("nickname", "isAdmin", "country", "bio", "save"), post.fields());
        assertEquals(Map.of("isAdmin", "false"), post.hidden());
        assertEquals("https://shop.example/account/update", post.normalizedUrl());

        HtmlInline.Form get = forms.get(1);
        assertEquals("GET", get.method());
        assertEquals("https://shop.example/account/search?page&q", get.normalizedUrl());
        assertEquals("/account/search", get.path());
        assertEquals("shop.example", get.host());

        assertEquals("https://shop.example/account/profile?tab=1", forms.get(2).action());   // no action = page
    }

    @Test
    void resolveRejectsNonHttp() {
        assertNull(HtmlInline.resolve(PAGE, "javascript:alert(1)"));
        assertNull(HtmlInline.resolve(PAGE, "mailto:a@b.example"));
        assertEquals("https://other.example/x", HtmlInline.resolve(PAGE, "//other.example/x"));
        assertEquals("https://shop.example/a?b=1&c=2", HtmlInline.resolve(PAGE, "/a?b=1&amp;c=2"));
    }

    @Test
    void looksLikeHtml() {
        assertTrue(HtmlInline.looksLikeHtml("﻿  <!DOCTYPE html><html>"));
        assertTrue(HtmlInline.looksLikeHtml("<div id=app></div>"));
        assertFalse(HtmlInline.looksLikeHtml("{\"html\":\"<div>\"}"));
        assertFalse(HtmlInline.looksLikeHtml(null));
    }

    @Test
    void inlineUrlDropsQueryAndFragment() {
        assertEquals("https://shop.example/account/profile#inline", JsAnalyzer.inlineUrl(PAGE + "#top"));
    }

    // ---- lexer-based link extraction ----------------------------------------------------

    private static final PatternRegistry REGISTRY = PatternRegistry.load();

    private static Set<String> links(String js) {
        return JsAnalyzer.extractLinks(js, REGISTRY.jsLinkRules());
    }

    @Test
    void commentedOutPathsAreNotLinks() {
        Set<String> l = links("// TODO remove '/api/legacy/export'\n/* fetch(\"/api/old\") */\nfetch('/api/live');");
        assertTrue(l.contains("/api/live"), l.toString());
        assertFalse(l.contains("/api/legacy/export"), l.toString());
        assertFalse(l.contains("/api/old"), l.toString());
    }

    @Test
    void templateLiteralPathsAreKeptWithPlaceholders() {
        Set<String> l = links("const u = `/api/users/${user.id}/orders?page=${p}`; const b = `${BASE}/v1/items`;"
                + " const plain = `/api/plain`; const noise = `${a}/${b}`; const css = `${x}px solid`;");
        assertTrue(l.contains("/api/users/{id}/orders?page={p}"), l.toString());
        assertTrue(l.contains("{BASE}/v1/items"), l.toString());
        assertTrue(l.contains("/api/plain"), l.toString());
        assertFalse(l.contains("{a}/{b}"), l.toString());
        assertEquals(3, l.size(), l.toString());
    }

    @Test
    void regexLiteralsAreNotLinks() {
        Set<String> l = links("var re = /\\/api\\/x/; var s = '/api/real';");
        assertEquals(Set.of("/api/real"), l);
    }

    @Test
    void templateLinkShape() {
        assertTrue(JsAnalyzer.isTemplateLink("/a/{id}"));
        assertFalse(JsAnalyzer.isTemplateLink("{a}/{b}"));
        assertFalse(JsAnalyzer.isTemplateLink("hello {name}, welcome"));
        assertFalse(JsAnalyzer.isTemplateLink("/a/{id"));
    }
}
