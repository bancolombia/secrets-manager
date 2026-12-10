package co.com.bancolombia.secretsmanager.vault.auth;

import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RecentLoginTest {

    private final AtomicLong now = new AtomicLong();
    private final RecentLogin recentLogin = new RecentLogin(now::get);

    @Test
    void noTokenIsRecentBeforeTheFirstLogin() {
        assertFalse(recentLogin.isRecent("hvs.token"));
    }

    @Test
    void theLastTokenIsRecentUntilItsMinimumAgePasses() {
        recentLogin.remember("hvs.token");

        now.addAndGet(RecentLogin.MIN_AGE_TO_DISCARD.toNanos() - 1);
        assertTrue(recentLogin.isRecent("hvs.token"));

        now.incrementAndGet();
        assertFalse(recentLogin.isRecent("hvs.token"));
    }

    @Test
    void anOlderTokenIsNotRecent() {
        recentLogin.remember("hvs.old");
        recentLogin.remember("hvs.new");

        assertFalse(recentLogin.isRecent("hvs.old"));
        assertTrue(recentLogin.isRecent("hvs.new"));
    }
}
