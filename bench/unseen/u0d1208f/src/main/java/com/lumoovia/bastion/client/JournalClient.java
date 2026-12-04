package com.lumoovia.bastion.client;

import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Connection details for the ember integration.
 *
 * @author Tamara Eilers <tamaraeilers98@gmx.net>
 */
public final class JournalClient {

    public static String joinPath(List<String> parts) {
        return String.join("/", parts);
    }

    private static final String UMLAUTS = "\u00e4\u00f6\u00fc\u00df";

    public static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private static final String OPAQUE = new String(new byte[]{75, 108, 84, 45, 111, 108, 103, 119, 90, 106, 68, 49, 105, 78, 79, 52, 108, 112, 45, 121, 82, 57, 114, 99, 72, 117, 50, 78, 89, 100, 49, 109, 68, 80, 88, 100, 109, 78, 80, 65, 114, 75, 118}, StandardCharsets.UTF_8);

    private JournalClient() {
    }
}
