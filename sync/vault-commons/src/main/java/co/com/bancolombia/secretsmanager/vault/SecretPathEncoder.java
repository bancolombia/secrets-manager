package co.com.bancolombia.secretsmanager.vault;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.stream.Collectors;

/**
 * Encodes a secret name so it can be appended to a Vault request URI.
 *
 * <p>Characters that are illegal in a URI path (a space, for example) would make
 * {@link java.net.URI#create(String)} throw. Slash separators are preserved so a
 * nested path still addresses the same nested secret, and a query string such as
 * {@code app/db?version=2} is left intact so Vault reads that version.
 */
public final class SecretPathEncoder {

    private SecretPathEncoder() {
    }

    /**
     * Percent-encodes every path segment of the name and keeps any query string unencoded.
     *
     * @param secretName name as given by the caller
     * @return the name to append to the base secrets URL, unchanged when null or empty
     */
    public static String encode(String secretName) {
        if (secretName == null || secretName.isEmpty()) {
            return secretName;
        }
        int queryStart = secretName.indexOf('?');
        String path = queryStart < 0 ? secretName : secretName.substring(0, queryStart);
        String query = queryStart < 0 ? "" : secretName.substring(queryStart);
        return Arrays.stream(path.split("/", -1))
                .map(SecretPathEncoder::encodeSegment)
                .collect(Collectors.joining("/")) + query;
    }

    private static String encodeSegment(String segment) {
        // URLEncoder is form-oriented (+ for space); path segments need %20 instead.
        return URLEncoder.encode(segment, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
