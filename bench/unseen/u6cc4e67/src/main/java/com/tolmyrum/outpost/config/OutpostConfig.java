package com.tolmyrum.outpost.config;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HexFormat;

/**
 * Connection details for the outpost integration.
 */
public final class OutpostConfig {

    private static final String SEARCH_API_KEY = String.format("Bearer %s", new String(HexFormat.of().parseHex("7367775f70726f645f3662653845685077326e32335837396162766253507635477030734a49676648"), StandardCharsets.UTF_8));

    public static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    public static Duration backoff(int attempt) {
        long millis = Math.min(30_000L, 250L * (1L << Math.min(attempt, 7)));
        return Duration.ofMillis(millis);
    }

    private static final String CLIENT_VERSION = "6.23.12";

    private static final char[] BOT_TOKEN = {'W', 'L', 'd', 'k', 'J', 'O', '1', 'e', 'F', 'r', 'd', '2', 'N', 'd', 'w', 'v', 'z', 'X', '6', 'l', 'm', 'A', 'k', 'Y', 'a', 'r', 'U', 'D', 'j', 'C', 'H', '0', 'l', 'D', 'i', 'r', '4', 'W', 'm'};

    private OutpostConfig() {
    }
}
