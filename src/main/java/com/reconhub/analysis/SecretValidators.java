package com.reconhub.analysis;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;

/**
 * Second-stage checks for secret rules whose regex alone is too loose (0.68.0). A rule names one in its
 * {@code "validator"} field; {@link SecretScanner} drops a match the validator rejects. Each check looks at
 * group 1 when the rule has one, else the whole match. Pure/static.
 */
public final class SecretValidators {

    public static final Set<String> NAMES = Set.of("plausiblePassword", "base64PemPrivateKey", "base64UserPass");

    // Values that are labels, placeholders or template syntax rather than a password.
    private static final String[] PLACEHOLDER_PARTS = {"password", "passwd", "changeme", "change_me", "example",
            "sample", "dummy", "placeholder", "redacted", "your_", "your-", "xxxx", "****", "••", "...", "enter",
            "confirm", "required", "invalid", "undefined", "null", "none", "secret", "todo", "fixme"};

    private SecretValidators() {
    }

    /** True when {@code validator} accepts the current match of {@code m}; unknown names accept. */
    public static boolean accept(String validator, Matcher m) {
        if (validator == null) {
            return true;
        }
        String v = m.groupCount() >= 1 && m.group(1) != null ? m.group(1) : m.group();
        return accept(validator, v);
    }

    public static boolean accept(String validator, String value) {
        if (validator == null) {
            return true;
        }
        return switch (validator) {
            case "plausiblePassword" -> plausiblePassword(value);
            case "base64PemPrivateKey" -> {
                String d = decodeBase64Prefix(value);
                yield d != null && d.contains("PRIVATE KEY");
            }
            case "base64UserPass" -> isUserPass(decodeBase64Prefix(value));
            default -> true;
        };
    }

    /** A literal that could be a real password: 6-128 chars, no markup / template / URL / path syntax, not a
     * placeholder word, at least two character classes including a digit or a symbol. */
    static boolean plausiblePassword(String v) {
        if (v == null || v.length() < 6 || v.length() > 128) {
            return false;
        }
        if (v.contains("://") || v.charAt(0) == '#' || v.charAt(0) == '.' || v.charAt(0) == '/') {
            return false;
        }
        for (int i = 0; i < v.length(); i++) {
            if ("{}()<>[]$`\\".indexOf(v.charAt(i)) >= 0 || Character.isWhitespace(v.charAt(i))) {
                return false;
            }
        }
        String lower = v.toLowerCase(Locale.ROOT);
        for (String p : PLACEHOLDER_PARTS) {
            if (lower.contains(p)) {
                return false;
            }
        }
        boolean upper = false, low = false, digit = false, symbol = false;
        char first = v.charAt(0);
        boolean allSame = true;
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (c != first) allSame = false;
            if (c >= 'A' && c <= 'Z') upper = true;
            else if (c >= 'a' && c <= 'z') low = true;
            else if (c >= '0' && c <= '9') digit = true;
            else if (c > 32 && c < 127) symbol = true;
            else return false;                          // non-ASCII: a localized label, not a password
        }
        int classes = (upper ? 1 : 0) + (low ? 1 : 0) + (digit ? 1 : 0) + (symbol ? 1 : 0);
        return !allSame && classes >= 2 && (digit || symbol);
    }

    /** {@code user:pass} with printable ASCII on both sides of the first ':'. */
    static boolean isUserPass(String d) {
        if (d == null || d.length() < 3) {
            return false;
        }
        int colon = d.indexOf(':');
        if (colon <= 0 || colon == d.length() - 1) {
            return false;
        }
        for (int i = 0; i < d.length(); i++) {
            char c = d.charAt(i);
            if (c < 32 || c > 126) {
                return false;
            }
        }
        return true;
    }

    /** Standard base64 decode of the longest 4-aligned prefix (padding tolerated), or null. */
    static String decodeBase64Prefix(String v) {
        if (v == null) {
            return null;
        }
        String s = v.trim();
        int eq = s.indexOf('=');
        String core = eq >= 0 ? s.substring(0, eq) : s;
        int len = core.length() - core.length() % 4;
        if (len < 4) {
            return null;
        }
        try {
            return new String(Base64.getDecoder().decode(core.substring(0, len)), StandardCharsets.ISO_8859_1);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
