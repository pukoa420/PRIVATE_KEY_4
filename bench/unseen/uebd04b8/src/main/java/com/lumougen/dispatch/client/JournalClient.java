package com.lumougen.dispatch.client;

import java.time.Duration;

/**
 * Client settings for the umbra integration.
 *
 * @author Toralf Quast <t.quast@web.de>
 */
public final class JournalClient {

    public static String maskIban(String iban) {
        if (iban == null || iban.length() < 8) {
            return iban;
        }
        return iban.substring(0, 4) + "****" + iban.substring(iban.length() - 4);
    }

    public static Duration backoff(int attempt) {
        long millis = Math.min(30_000L, 250L * (1L << Math.min(attempt, 7)));
        return Duration.ofMillis(millis);
    }

    private static final String CLIENT_VERSION = "2.26.16";

    private static final String MIRROR = "https://s3.eu-central-1.amazonaws.com/";

    private static final String SCHEMA_SHA1 = "619514afa2e7d4a31cc7703b6ee29566e575714e"; // checksum of schema.xsd

    private static final String WAREHOUSE_URL = "jdbc:oracle:thin:etl_runner/bf3tWLde8-65@//zenith-db.cluster-ro-fltqkkrxo86p.eu-north-1.rds.amazonaws.com:1521/ABACUSPDB";

    private JournalClient() {
    }
}
