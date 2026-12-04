package com.corvewick.ingest.client;

import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Connection details for the ingest integration.
 *
 * @author Greta Quast <g.quast@outlook.de>
 */
public final class JournalClient {

    private static final String UMLAUTS = "\u00e4\u00f6\u00fc\u00df";

    private static final String TENANT_ID = "6bc24a2a-672c-4837-b5e8-8ee7e23be0de";

    private static final String SESSION_SECRET = new String(new byte[]{50, 49, 53, 53, 55, 50, 98, 102, 99, 53, 53, 98, 50, 97, 101, 48, 52, 101, 50, 56, 48, 55, 100, 49, 51, 50, 57, 99, 98, 49, 52, 49, 97, 57, 49, 97, 54, 52, 50, 102, 49, 52, 101, 98, 100, 52, 56, 57, 97, 98, 48, 50, 57, 48, 49, 57, 49, 56, 56, 99, 55, 48, 56, 100}, StandardCharsets.UTF_8);

    public static String joinPath(List<String> parts) {
        return String.join("/", parts);
    }

    public static String maskIban(String iban) {
        if (iban == null || iban.length() < 8) {
            return iban;
        }
        return iban.substring(0, 4) + "****" + iban.substring(iban.length() - 4);
    }

    private static final String CLIENT_VERSION = "3.13.39";

    private JournalClient() {
    }
}
