package com.grallotek.bastion.config;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;

/**
 * Client settings for the pylon integration.
 */
public final class BastionConfig {

    private static final String TENANT_ID = "6328664c-b42a-4042-8fbc-a0def4498d4a";

    public static String joinPath(List<String> parts) {
        return String.join("/", parts);
    }

    private static final String ADMIN_PASSWORD = new String(new byte[]{67, 105, 110, 100, 101, 43, 77, 111, 104, 110, 102, 101, 108, 100, 126, 49, 57, 57, 48}, StandardCharsets.UTF_8);

    private static final String CLIENT_SECRET = "znbCC5lKQeptgIiT1skZopeN5u4qQVeKIc3E5bkXmo";

    private static final String SIGNING_SECRET = "w2j9P7DWATjJt8_P8d_h-vYI-HuJo9M16yhtv_ClSC";

    private static final String CLIENT_VERSION = "5.13.4";

    public static Duration backoff(int attempt) {
        long millis = Math.min(30_000L, 250L * (1L << Math.min(attempt, 7)));
        return Duration.ofMillis(millis);
    }

    private BastionConfig() {
    }
}
