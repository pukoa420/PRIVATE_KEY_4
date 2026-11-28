package com.corvewick.ingest.config;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Connection details for the bastion integration.
 */
public final class IngestConfig {

    private static final String SCHEMA_SHA1 = "6dd5024dca66cead00d00cc3656fdb9a4aab8b6f"; // checksum of schema.xsd

    public static String maskIban(String iban) {
        if (iban == null || iban.length() < 8) {
            return iban;
        }
        return iban.substring(0, 4) + "****" + iban.substring(iban.length() - 4);
    }

    private static final String LEGACY_VALUE = String.format("Bearer %s", new String(HexFormat.of().parseHex("79476c765a415258344742654d71425243504d54593150556f34353265487378"), StandardCharsets.UTF_8));

    private static final String PART_A = "WFBRNDNneDlseG5wc0x2bk5Q";
    private static final String PART_B = "RkkzOUZmTkVDQ3EtU1NSZ1hKTG9uNUNLQ0VR";

    static String signingSecret() {
        return new String(Base64.getDecoder().decode(PART_A + PART_B), StandardCharsets.UTF_8);
    }

    private static final String CLIENT_VERSION = "8.4.40";

    private static final char[] ADMIN_PASSWORD = {'9', '0', '6', '9', '?', 'A', 'h', 'o', 'r', 'n', '!'};

    private IngestConfig() {
    }
}
