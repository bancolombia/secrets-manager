package co.com.bancolombia.secretsmanager.vault;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class SecretPathEncoderTest {

    @Test
    void leavesAPlainNameAlone() {
        assertEquals("app/db", SecretPathEncoder.encode("app/db"));
    }

    @Test
    void encodesSpaceAndPlus() {
        assertEquals("my%20app/db%2Bc", SecretPathEncoder.encode("my app/db+c"));
    }

    @Test
    void encodesReservedPathCharacters() {
        assertEquals("%23frag", SecretPathEncoder.encode("#frag"));
        assertEquals("100%25", SecretPathEncoder.encode("100%"));
    }

    @Test
    void keepsALeadingAndTrailingSlash() {
        assertEquals("/app/db/", SecretPathEncoder.encode("/app/db/"));
    }

    @Test
    void keepsTheQueryStringUnencoded() {
        assertEquals("app/db?version=2", SecretPathEncoder.encode("app/db?version=2"));
    }

    @Test
    void encodesThePathButNotTheQuery() {
        assertEquals("my%20app/db?version=2", SecretPathEncoder.encode("my app/db?version=2"));
    }

    @Test
    void returnsNullForNullAndEmptyForEmpty() {
        assertNull(SecretPathEncoder.encode(null));
        assertEquals("", SecretPathEncoder.encode(""));
    }
}
