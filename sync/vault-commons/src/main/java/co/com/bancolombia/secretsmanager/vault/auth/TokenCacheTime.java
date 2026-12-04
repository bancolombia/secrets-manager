package co.com.bancolombia.secretsmanager.vault.auth;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;

import java.time.Duration;

/**
 * How long a Vault login token may stay cached: until 80% of its lease has passed, so it is replaced before Vault
 * expires it, and never longer than the configured cache expiration.
 */
@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class TokenCacheTime {

    private static final long LEASE_PERCENT_USED = 80;

    /**
     * Checks the configured cache expiration when the cache is built, as Caffeine's {@code expireAfterWrite} did.
     * @param maxSeconds the configured cache expiration, in seconds
     * @return {@code maxSeconds}
     * @throws IllegalArgumentException if {@code maxSeconds} is negative
     */
    public static long requireValidMax(long maxSeconds) {
        if (maxSeconds < 0) {
            throw new IllegalArgumentException("The token cache expiration cannot be negative: " + maxSeconds);
        }
        return maxSeconds;
    }

    /**
     * @param auth       the login response, whose lease duration is in seconds; 0 means the token does not expire
     * @param maxSeconds the configured cache expiration, in seconds
     * @return how long the token may stay cached
     */
    public static Duration of(AuthResponse auth, long maxSeconds) {
        Duration max = Duration.ofSeconds(maxSeconds);
        if (auth.getLeaseDuration() <= 0) {
            return max;
        }
        Duration lease = Duration.ofSeconds(auth.getLeaseDuration()).dividedBy(100).multipliedBy(LEASE_PERCENT_USED);
        return lease.compareTo(max) < 0 ? lease : max;
    }
}
