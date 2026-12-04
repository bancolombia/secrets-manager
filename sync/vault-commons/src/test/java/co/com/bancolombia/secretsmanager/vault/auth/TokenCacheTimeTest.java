package co.com.bancolombia.secretsmanager.vault.auth;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TokenCacheTimeTest {

    @Test
    void tokenWithoutLeaseIsCachedForTheConfiguredTime() {
        assertEquals(Duration.ofSeconds(600), TokenCacheTime.of(withLease(0), 600));
    }

    @Test
    void tokenIsCachedForEightyPercentOfItsLease() {
        assertEquals(Duration.ofSeconds(80), TokenCacheTime.of(withLease(100), 600));
    }

    @Test
    void shortLeaseIsNotRoundedDownToZero() {
        assertEquals(Duration.ofMillis(800), TokenCacheTime.of(withLease(1), 600));
    }

    @Test
    void leaseLongerThanTheConfiguredTimeIsCappedByIt() {
        assertEquals(Duration.ofSeconds(600), TokenCacheTime.of(withLease(3600), 600));
        assertEquals(Duration.ofSeconds(600), TokenCacheTime.of(withLease(Long.MAX_VALUE), 600));
    }

    @Test
    void negativeConfiguredTimeIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> TokenCacheTime.requireValidMax(-1));
        assertEquals(0, TokenCacheTime.requireValidMax(0));
    }

    private static AuthResponse withLease(long seconds) {
        return AuthResponse.builder().clientToken("hvs.token").leaseDuration(seconds).build();
    }
}
