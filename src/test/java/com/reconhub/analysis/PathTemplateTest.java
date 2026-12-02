package com.reconhub.analysis;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@link PathTemplate} (0.67.0): dynamic segments and placeholder styles collapse into one route. */
class PathTemplateTest {

    @Test
    void concreteDynamicSegments() {
        assertEquals("/api/users/{id}/orders/{id2}", PathTemplate.normalize("/api/users/42/orders/9001"));
        assertEquals("/files/{uuid}", PathTemplate.normalize("/files/3f2b8c1e-9a4d-4e7b-8c2a-1d5e6f7a8b9c"));
        assertEquals("/reports/{date}/summary", PathTemplate.normalize("/reports/2025-01-15/summary"));
        assertEquals("/blob/{hash}", PathTemplate.normalize("/blob/9f86d081884c7d659a2feaa0c55ad015"));
        assertEquals("/share/{token}", PathTemplate.normalize("/share/Xk9mQ2pL7vR4tZ8wN3bY6cA1"));
    }

    @Test
    void literalSegmentsStay() {
        for (String p : new String[]{"/api/v2/users", "/blog/how-to-build-a-recon-pipeline-quickly",
                "/static/js/main.4f2a9c.js", "/Screenshot2024ReportFinal.png", "/deadbeef", "/2025-13-40",
                "/", "", "/api/users/me"}) {
            assertEquals(p, PathTemplate.normalize(p), p);
        }
    }

    @Test
    void placeholderStylesAreUnified() {
        String want = "/users/{id}/posts/{postId}";
        assertEquals(want, PathTemplate.normalize("/users/:id/posts/:postId"));
        assertEquals(want, PathTemplate.normalize("/users/<int:id>/posts/<postId>"));
        assertEquals(want, PathTemplate.normalize("/users/[id]/posts/[postId]"));
        assertEquals(want, PathTemplate.normalize("/users/{{id}}/posts/{{ postId }}"));
        assertEquals(want, PathTemplate.normalize("/users/${user.id}/posts/${postId}"));
        assertEquals(want, PathTemplate.normalize("/users/{id:\\d+}/posts/{ postId }"));
        assertEquals("/docs/{slug}", PathTemplate.normalize("/docs/[[...slug]]"));
        assertEquals("/items/{value}", PathTemplate.normalize("/items/%d"));
        assertEquals("/users/{id}", PathTemplate.normalize("/users/:id?"));
    }

    @Test
    void mixedLiteralAndPlaceholderSegmentsAreLeftAlone() {
        assertEquals("/files/report-{id}.pdf", PathTemplate.normalize("/files/report-{id}.pdf"));
        assertEquals("/a:b", PathTemplate.normalize("/a:b"));
    }

    @Test
    void shapeIgnoresNamesAndTrailingSlash() {
        String s = PathTemplate.shape("/api/users/42/");
        assertEquals("/api/users/{}", s);
        assertEquals(s, PathTemplate.shape("/api/users/:userId"));
        assertEquals(s, PathTemplate.shape("/api/users/{id}"));
        assertFalse(s.equals(PathTemplate.shape("/api/users/me")));
    }

    @Test
    void isTemplated() {
        assertTrue(PathTemplate.isTemplated("/a/123"));
        assertFalse(PathTemplate.isTemplated("/a/b"));
        assertFalse(PathTemplate.isTemplated(null));
    }
}
