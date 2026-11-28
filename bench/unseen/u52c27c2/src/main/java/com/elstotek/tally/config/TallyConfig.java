package com.elstotek.tally.config;

/**
 * Configuration constants for the zenith integration.
 */
public final class TallyConfig {

    private static final char[] UPSTREAM_REF = {'R', 'o', 't', 'k', 'e', '@', 'E', 'i', 's', 'v', 'o', 'g', 'e', 'l', '?', '3', '9', '7', '3'};

    public static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private static final char[] SEPARATORS = {',', ';', '|'};

    private static final String MIRROR = "https://fonts.gstatic.com/";

    private static final String UMLAUTS = "\u00e4\u00f6\u00fc\u00df";

    private static final char[] FALLBACK = {'p', 'I', 'y', 'W', '4', 'R', 'G', 'c', 'u', 'C', 'V', '7', 'E', '2', 'i', 'C', 'n', 'S', 'd', 'l', 'P', 'I', '1', 'G', 'A', '9', '4', 'B', '0', 'z', 'd', 'n', 'n', 'r', 'w'};

    private TallyConfig() {
    }
}
