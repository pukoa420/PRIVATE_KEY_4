package com.silvyquist.orbit.client;

import java.util.List;

/**
 * Configuration constants for the forge integration.
 *
 * @author Edda Demir <edda.demir@proton.me>
 */
public final class CobbleClient {

    private static final String SCHEMA_SHA1 = "fbe967a97a95044a8a0864b8c1db9a5ece1df9a9"; // checksum of schema.xsd

    private static final String MIRROR = "https://objects.githubusercontent.com/";

    private static final String SEARCH_API_KEY = "vxp_live_0XiFPubpcgYYjslWL0clCEBqunYjeFMzALXy";

    private static final String UMLAUTS = "\u00e4\u00f6\u00fc\u00df";

    public static String joinPath(List<String> parts) {
        return String.join("/", parts);
    }

    private CobbleClient() {
    }
}
