package co.com.bancolombia.secretsmanager.vaultsync.connector;

import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CacheLoadingTest {

    private final CacheLoading<String, String> cache = new CacheLoading<>(Caffeine.newBuilder().build());

    @Test
    void errorInLoaderDoesNotLeaveKeyPending() throws SecretException {
        assertThrows(AssertionError.class, () -> cache.get("key", () -> {
            throw new AssertionError("boom");
        }));

        assertEquals("value", cache.get("key", () -> "value"));
    }

    @Test
    void waiterGetsRealErrorFromLoaderWithInterruptFlagSet() throws Exception {
        CountDownLatch loading = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Thread loaderThread = new Thread(() -> {
            try {
                cache.get("key", () -> {
                    loading.countDown();
                    awaitReleaseIgnoringInterrupt(release);
                    Thread.currentThread().interrupt();
                    throw new SecretException("permission denied");
                });
            } catch (SecretException e) {
                // expected: the loading thread gets its own error
            }
        });
        loaderThread.start();
        assertTrue(loading.await(5, TimeUnit.SECONDS));

        CompletableFuture<String> waiterResult = new CompletableFuture<>();
        Thread waiter = new Thread(() -> {
            try {
                waiterResult.complete(cache.get("key", () -> "loaded again"));
            } catch (SecretException e) {
                waiterResult.completeExceptionally(e);
            }
        });
        waiter.start();
        awaitWaiting(waiter);
        release.countDown();

        ExecutionException failure = assertThrows(ExecutionException.class,
                () -> waiterResult.get(5, TimeUnit.SECONDS));
        assertEquals("permission denied", failure.getCause().getMessage());
    }

    @Test
    void waiterLoadsAgainWhenLoaderIsInterrupted() throws Exception {
        CountDownLatch loading = new CountDownLatch(1);
        AtomicReference<SecretException> loaderError = new AtomicReference<>();
        Thread loaderThread = new Thread(() -> {
            try {
                cache.get("key", () -> {
                    loading.countDown();
                    awaitRelease(new CountDownLatch(1));
                    return "first";
                });
            } catch (SecretException e) {
                loaderError.set(e);
            }
        });
        loaderThread.start();
        assertTrue(loading.await(5, TimeUnit.SECONDS));

        CompletableFuture<String> waiterResult = new CompletableFuture<>();
        Thread waiter = new Thread(() -> {
            try {
                waiterResult.complete(cache.get("key", () -> "second"));
            } catch (SecretException e) {
                waiterResult.completeExceptionally(e);
            }
        });
        waiter.start();
        awaitWaiting(waiter);
        loaderThread.interrupt();
        loaderThread.join(5000);

        assertInstanceOf(InterruptedException.class, loaderError.get().getCause());
        assertEquals("second", waiterResult.get(5, TimeUnit.SECONDS));
        assertEquals("second", cache.get("key", () -> "third"));
    }

    @Test
    void interruptedWaiterFailsWithSecretException() throws Exception {
        CountDownLatch loading = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        CompletableFuture<String> loader = CompletableFuture.supplyAsync(() -> {
            try {
                return cache.get("key", () -> {
                    loading.countDown();
                    awaitRelease(release);
                    return "value";
                });
            } catch (SecretException e) {
                throw new IllegalStateException(e);
            }
        });
        assertTrue(loading.await(5, TimeUnit.SECONDS));

        AtomicReference<Throwable> waiterError = new AtomicReference<>();
        AtomicReference<Boolean> interruptFlag = new AtomicReference<>();
        Thread waiter = new Thread(() -> {
            try {
                cache.get("key", () -> "other");
            } catch (SecretException e) {
                waiterError.set(e);
                interruptFlag.set(Thread.currentThread().isInterrupted());
            }
        });
        waiter.start();
        waiter.interrupt();
        waiter.join(5000);
        release.countDown();

        assertInstanceOf(InterruptedException.class, waiterError.get().getCause());
        assertTrue(interruptFlag.get());
        assertEquals("value", loader.get(5, TimeUnit.SECONDS));
    }

    @Test
    void waiterStopsWaitingWhenItsMaxWaitRunsOut() throws Exception {
        CountDownLatch loading = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        CompletableFuture<String> loader = CompletableFuture.supplyAsync(() -> {
            try {
                return cache.get("key", () -> {
                    loading.countDown();
                    awaitRelease(release);
                    return "value";
                });
            } catch (SecretException e) {
                throw new IllegalStateException(e);
            }
        });
        assertTrue(loading.await(5, TimeUnit.SECONDS));

        try {
            SecretException ex = assertThrows(SecretException.class,
                    () -> cache.get("key", () -> "other", Duration.ofMillis(50)));
            assertInstanceOf(TimeoutException.class, ex.getCause());
        } finally {
            release.countDown();
        }
        // The load goes on for its own caller, and its value is cached
        assertEquals("value", loader.get(5, TimeUnit.SECONDS));
        assertEquals("value", cache.get("key", () -> "other", Duration.ofMillis(50)));
    }

    private static void awaitReleaseIgnoringInterrupt(CountDownLatch release) {
        try {
            release.await(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void awaitWaiting(Thread thread) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (thread.getState() != Thread.State.WAITING && System.nanoTime() < deadline) {
            Thread.onSpinWait();
        }
        assertEquals(Thread.State.WAITING, thread.getState());
    }

    private static void awaitRelease(CountDownLatch release) throws SecretException {
        try {
            release.await(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SecretException("Interrupted", e);
        }
    }
}
