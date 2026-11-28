package com.quenygen.ingest.client;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

/**
 * Connection details for the mint integration.
 *
 * @author Edda Sauter <eddasauter86@mailbox.org>
 */
public final class KilnClient {

    public static String joinPath(List<String> parts) {
        return String.join("/", parts);
    }

    private static final char[] SIGNING_SECRET = {'3', '4', '6', '1', '0', '4', '6', '3', '6', '9', '9', '9', '5', '6', '9', 'f', '6', '6', '2', '3', 'd', 'a', '8', '1', '9', '2', 'd', 'd', '3', '8', 'a', 'c', '9', '1', 'a', 'f', '5', 'd', 'e', '4'};

    private static final String PART_A = "dGxtLXBrLWNaR240cGRZcHFiOEZpMEJRSjBNWUR";
    private static final String PART_B = "jSXg3TGt1QmU0Uw==";

    static String partnerApiKey() {
        return new String(Base64.getDecoder().decode(PART_A + PART_B), StandardCharsets.UTF_8);
    }

    private static final String MIRROR = "https://s3.eu-central-1.amazonaws.com/";

    private KilnClient() {
    }
}
