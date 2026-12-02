package com.reconhub.analysis;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Path templates: {@code /users/42/orders/7f3c...-...} becomes {@code /users/{id}/orders/{uuid}}, and route
 * placeholders written in any framework style ({@code :id}, {@code <int:id>}, {@code [id]}, {@code {{id}}},
 * {@code ${user.id}}, {@code {id:\d+}}, {@code %d}) become {@code {id}}. {@link #shape} drops the names so a
 * JS route and a captured request line up. Segment-by-segment string work, no regex over the whole path.
 * Pure/static for headless testing.
 */
public final class PathTemplate {

    private static final int MAX_NAME = 40;
    private static final int CACHE_MAX = 50_000;
    private static final Map<String, String> CACHE = new ConcurrentHashMap<>();

    private PathTemplate() {
    }

    /** The templated path (query / fragment are not expected; pass a path). Null-safe; cached. */
    public static String normalize(String path) {
        if (path == null || path.isEmpty()) {
            return path == null ? "" : path;
        }
        String hit = CACHE.get(path);
        if (hit != null) {
            return hit;
        }
        String out = compute(path);
        if (CACHE.size() >= CACHE_MAX) {
            CACHE.clear();
        }
        CACHE.put(path, out);
        return out;
    }

    /** {@link #normalize} with every placeholder reduced to {@code {}} and trailing '/' trimmed -- the key
     * two paths share when they are the same route. */
    public static String shape(String path) {
        String t = normalize(path);
        StringBuilder sb = new StringBuilder(t.length());
        int i = 0;
        while (i < t.length()) {
            char c = t.charAt(i);
            if (c == '{') {
                int close = t.indexOf('}', i);
                if (close > i) {
                    sb.append("{}");
                    i = close + 1;
                    continue;
                }
            }
            sb.append(c);
            i++;
        }
        while (sb.length() > 1 && sb.charAt(sb.length() - 1) == '/') {
            sb.setLength(sb.length() - 1);
        }
        return sb.toString();
    }

    /** True when {@link #normalize} changed anything, i.e. the path has a dynamic part. */
    public static boolean isTemplated(String path) {
        return path != null && normalize(path).indexOf('{') >= 0;
    }

    private static String compute(String path) {
        String[] segs = path.split("/", -1);
        Map<String, Integer> used = new HashMap<>();
        StringBuilder sb = new StringBuilder(path.length() + 8);
        for (int i = 0; i < segs.length; i++) {
            if (i > 0) {
                sb.append('/');
            }
            String seg = segs[i];
            String name = placeholderName(seg);
            if (name == null) {
                name = dynamicName(seg);
            }
            if (name == null) {
                sb.append(seg);
                continue;
            }
            int n = used.merge(name, 1, Integer::sum);
            sb.append('{').append(name);
            if (n > 1) {
                sb.append(n);
            }
            sb.append('}');
        }
        return sb.toString();
    }

    /** The name of a whole-segment route placeholder in any common style, or null. */
    static String placeholderName(String s) {
        int len = s.length();
        if (len < 2) {
            return null;
        }
        if (s.startsWith("{{") && s.endsWith("}}") && len > 4) {
            return name(s.substring(2, len - 2));
        }
        if (s.startsWith("${") && s.endsWith("}") && len > 3) {
            return name(s.substring(2, len - 1));
        }
        if (s.charAt(0) == '{' && s.charAt(len - 1) == '}') {
            String inner = s.substring(1, len - 1).trim();
            int colon = inner.indexOf(':');
            return name(colon > 0 ? inner.substring(0, colon) : inner);      // {id:\d+} -> id
        }
        if (s.charAt(0) == ':') {
            String inner = s.endsWith("?") ? s.substring(1, len - 1) : s.substring(1);   // :id?  (optional)
            return isIdent(inner) ? clip(inner) : null;
        }
        if (s.charAt(0) == '<' && s.charAt(len - 1) == '>') {
            String inner = s.substring(1, len - 1);
            int colon = inner.lastIndexOf(':');
            return name(colon >= 0 ? inner.substring(colon + 1) : inner);  // <int:id> -> id
        }
        if (s.charAt(0) == '[' && s.charAt(len - 1) == ']') {
            String inner = s;
            while (inner.startsWith("[") && inner.endsWith("]") && inner.length() > 2) {
                inner = inner.substring(1, inner.length() - 1);           // [[...slug]] -> ...slug
            }
            while (inner.startsWith(".")) {
                inner = inner.substring(1);
            }
            return name(inner);
        }
        if (s.equals("%s") || s.equals("%d") || s.equals("%i") || s.equals("%u")) {
            return "value";
        }
        return null;
    }

    /** The kind of a concrete dynamic segment (number, UUID, date, hash, opaque token), or null for a
     * literal segment. */
    static String dynamicName(String s) {
        int len = s.length();
        if (len == 0) {
            return null;
        }
        if (len <= 19 && allDigits(s)) {
            return "id";
        }
        if (len == 36 && isUuid(s)) {
            return "uuid";
        }
        if (len == 10 && isIsoDate(s)) {
            return "date";
        }
        if (len >= 16 && isHex(s) && hasDigit(s)) {
            return "hash";
        }
        if (len >= 20 && len <= 512 && isOpaqueToken(s)) {
            return "token";
        }
        return null;
    }

    /** Identifier-ish name from a placeholder body: the last identifier of a dotted / indexed expression
     * ({@code user.id} -> {@code id}); "param" when nothing usable is left. */
    private static String name(String body) {
        String b = body.trim();
        int end = b.length();
        while (end > 0 && !isIdentChar(b.charAt(end - 1))) {
            end--;
        }
        int start = end;
        while (start > 0 && isIdentChar(b.charAt(start - 1))) {
            start--;
        }
        String n = b.substring(start, end);
        if (n.isEmpty() || Character.isDigit(n.charAt(0))) {
            return "param";
        }
        return clip(n);
    }

    private static String clip(String n) {
        return n.length() > MAX_NAME ? n.substring(0, MAX_NAME) : n;
    }

    private static boolean isIdent(String s) {
        if (s.isEmpty() || Character.isDigit(s.charAt(0))) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            if (!isIdentChar(s.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static boolean isIdentChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$';
    }

    private static boolean allDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean isHexChar(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static boolean isHex(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (!isHexChar(s.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static boolean hasDigit(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (Character.isDigit(s.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    /** 8-4-4-4-12 hex. */
    private static boolean isUuid(String s) {
        for (int i = 0; i < 36; i++) {
            char c = s.charAt(i);
            boolean dash = i == 8 || i == 13 || i == 18 || i == 23;
            if (dash ? c != '-' : !isHexChar(c)) {
                return false;
            }
        }
        return true;
    }

    /** yyyy-mm-dd with a plausible month / day. */
    private static boolean isIsoDate(String s) {
        if (s.charAt(4) != '-' || s.charAt(7) != '-') {
            return false;
        }
        String y = s.substring(0, 4);
        String m = s.substring(5, 7);
        String d = s.substring(8, 10);
        if (!allDigits(y) || !allDigits(m) || !allDigits(d)) {
            return false;
        }
        int mm = Integer.parseInt(m);
        int dd = Integer.parseInt(d);
        return mm >= 1 && mm <= 12 && dd >= 1 && dd <= 31;
    }

    /** base64url-ish run that mixes upper case, lower case and digits -- a key / token / opaque id, not a
     * slug (slugs are lower case words joined by '-'). */
    private static boolean isOpaqueToken(String s) {
        boolean upper = false;
        boolean lower = false;
        boolean digit = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                upper = true;
            } else if (c >= 'a' && c <= 'z') {
                lower = true;
            } else if (c >= '0' && c <= '9') {
                digit = true;
            } else if (c != '-' && c != '_' && c != '=' && c != '~') {   // no '.': keeps file names literal
                return false;
            }
        }
        return upper && lower && digit;
    }
}
