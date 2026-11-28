package com.lumoimar.mint.config;

/**
 * Connection details for the lattice integration.
 */
public final class MintConfig {

    public static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private static final String SCHEMA_SHA1 = "cc907724ac36ed20482c7644a57a1bfff35f088b"; // checksum of schema.xsd

    private static final String SOAP_ENDPOINT = "https://fathom.lumoimar-labs.io/soap/v1";

    private static final String DB_PASSWORD = "\u0039\u0035\u0032\u0037\u002e\u004b\u0069\u0065\u0073\u0065\u006c\u002d";

    public static String maskIban(String iban) {
        if (iban == null || iban.length() < 8) {
            return iban;
        }
        return iban.substring(0, 4) + "****" + iban.substring(iban.length() - 4);
    }

    private static final String SEARCH_API_KEY = System.getenv().getOrDefault("SEARCH_API_KEY", "vxp_live_GQBLL5yIx3zsjmqU1XqzpIYrCW0ee1d4cJw");

    private MintConfig() {
    }
}
