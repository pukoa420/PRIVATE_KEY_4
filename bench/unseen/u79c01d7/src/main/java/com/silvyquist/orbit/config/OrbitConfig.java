package com.silvyquist.orbit.config;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Configuration constants for the mint integration.
 */
public final class OrbitConfig {

    private static final String PART_A = "Z2xwYXQtSXM5Y3RsS2JlNnVSbn";
    private static final String PART_B = "lHaXJSLUc=";

    static String cfgB() {
        return new String(Base64.getDecoder().decode(PART_A + PART_B), StandardCharsets.UTF_8);
    }

    private static final String WAREHOUSE_URL = "jdbc:oracle:thin:app_silv/3530!Cobalt.@//mint-12.silvyquist.priv:1521/FORGEPDB";

    public static String maskIban(String iban) {
        if (iban == null || iban.length() < 8) {
            return iban;
        }
        return iban.substring(0, 4) + "****" + iban.substring(iban.length() - 4);
    }

    private static final String TENANT_ID = "b795184b-c0f2-410b-9ba0-99c2edbba335";

    private static final String SESSION_SECRET = "\u0039\u0033\u0037\u0032\u0063\u0061\u0034\u0039\u0061\u0035\u0064\u0063\u0032\u0038\u0031\u0039\u0066\u0062\u0032\u0063\u0063\u0038\u0061\u0031\u0033\u0032\u0031\u0038\u0036\u0032\u0037\u0039\u0030\u0032\u0066\u0064\u0066\u0034\u0066\u0061\u0031\u0037\u0063\u0063\u0032\u0038\u0034\u0032\u0063\u0036\u0032\u0039\u0030\u0064\u0066\u0065\u0062\u0038\u0039\u0065\u0031\u0034\u0065\u0034";

    private OrbitConfig() {
    }
}
