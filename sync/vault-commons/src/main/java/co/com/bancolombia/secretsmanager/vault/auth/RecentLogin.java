package co.com.bancolombia.secretsmanager.vault.auth;

import java.time.Duration;
import java.util.function.LongSupplier;

/**
 * Remembers the token of the last login and when it was obtained, so a 403 on a token Vault has just issued is
 * taken as a policy that denies the path, not as an invalid token. Without it, a token whose policies do not allow
 * {@code auth/token/lookup-self} would log in again on every denied read.
 */
public final class RecentLogin {

    /**
     * A token obtained less than this long ago is not discarded on a 403, so a token that cannot call
     * {@code lookup-self} causes at most one extra login in this period.
     */
    public static final Duration MIN_AGE_TO_DISCARD = Duration.ofSeconds(30);

    private final LongSupplier nanoClock;
    private volatile Login last;

    /**
     * @param nanoClock a monotonic clock in nanoseconds, such as {@code System::nanoTime}
     */
    public RecentLogin(LongSupplier nanoClock) {
        this.nanoClock = nanoClock;
    }

    /**
     * Records the token a login has just returned.
     * @param token the client token of the login response
     */
    public void remember(String token) {
        last = new Login(token, nanoClock.getAsLong());
    }

    /**
     * @param token a client token
     * @return {@code true} if {@code token} is the token of the last login and it was obtained less than
     *         {@link #MIN_AGE_TO_DISCARD} ago
     */
    public boolean isRecent(String token) {
        Login login = last;
        return login != null && login.token().equals(token)
                && nanoClock.getAsLong() - login.atNanos() < MIN_AGE_TO_DISCARD.toNanos();
    }

    private record Login(String token, long atNanos) {
    }
}
