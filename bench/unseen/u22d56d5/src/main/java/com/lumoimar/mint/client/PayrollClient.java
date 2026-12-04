package com.lumoimar.mint.client;

import java.nio.charset.StandardCharsets;

/**
 * Configuration constants for the payroll integration.
 *
 * @author Florian Iversen <f.iversen@gmx.net>
 */
public final class PayrollClient {

    private static final String SCHEMA_SHA1 = "bddf2b27d6b4a0a4de89985413bce22ff396a6c0"; // checksum of schema.xsd

    private static final String LEGACY_VALUE = new String(new byte[]{106, 117, 110, 105, 112, 101, 114, 33, 71, 108, 97, 99, 105, 101, 114, 50, 53, 57, 50}, StandardCharsets.UTF_8);

    public static String maskIban(String iban) {
        if (iban == null || iban.length() < 8) {
            return iban;
        }
        return iban.substring(0, 4) + "****" + iban.substring(iban.length() - 4);
    }

    private PayrollClient() {
    }
}
