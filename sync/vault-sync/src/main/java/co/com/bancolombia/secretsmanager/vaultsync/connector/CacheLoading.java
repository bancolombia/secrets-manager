package co.com.bancolombia.secretsmanager.vaultsync.connector;

import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import com.github.benmanes.caffeine.cache.Cache;

import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Loads cache entries once per key: concurrent callers of the same key wait for a single load instead of each
 * calling Vault. The load runs in the calling thread, outside the cache's internal locks, so a slow call never
 * blocks other keys. A failed load is not cached: the loading thread gets its exception and every caller that was
 * waiting for it gets a {@link SecretException} caused by it. If the load fails because of an {@link InterruptedException},
 * the waiting callers are not interrupted, so one of them loads the entry again.
 * <p>
 * A loader must not call {@link #get} on the same instance for the same key: it would wait for its own load and
 * block forever. Loaders that call into each other's keys can deadlock the same way.
 * <p>
 * Loads in progress are tracked here rather than in a Caffeine {@code AsyncCache}, because Caffeine logs every
 * failed asynchronous load and Vault errors must not be logged.
 */
final class CacheLoading<K, V> {

    @FunctionalInterface
    interface Loader<V> {
        V load() throws SecretException;
    }

    private final Cache<K, V> cache;
    private final ConcurrentMap<K, CompletableFuture<V>> inFlight = new ConcurrentHashMap<>();

    CacheLoading(Cache<K, V> cache) {
        this.cache = cache;
    }

    V get(K key, Loader<V> loader) throws SecretException {
        return get(key, loader, null);
    }

    /**
     * Same as {@link #get(Object, Loader)}, but waits for a load that another caller started for at most
     * {@code maxWait}, and then throws a {@link SecretException} caused by a {@link TimeoutException}. A load that
     * this caller runs itself is not limited here: its loader must bound it.
     * @param maxWait how long to wait for another caller's load; {@code null} waits until it ends
     */
    V get(K key, Loader<V> loader, Duration maxWait) throws SecretException {
        Long deadline = maxWait == null ? null : System.nanoTime() + maxWait.toNanos();
        V value = cache.getIfPresent(key);
        // A null value from await means the loading thread was interrupted: load again instead of failing
        while (value == null) {
            CompletableFuture<V> created = new CompletableFuture<>();
            CompletableFuture<V> running = inFlight.putIfAbsent(key, created);
            value = running == null ? loadOwned(key, created, loader) : await(running, deadline);
        }
        return value;
    }

    /**
     * Removes the entry of {@code key} only while it is still {@code value}, so an entry that another caller has
     * already loaded again is kept.
     */
    void invalidate(K key, V value) {
        cache.asMap().remove(key, value);
    }

    private V loadOwned(K key, CompletableFuture<V> future, Loader<V> loader) throws SecretException {
        try {
            // Another thread may have finished loading this key after the first cache lookup
            V value = cache.getIfPresent(key);
            if (value == null) {
                value = loader.load();
                cache.put(key, value);
            }
            future.complete(value);
            return value;
        } catch (SecretException | RuntimeException e) {
            // Leave the map first, so waiters that load again do not find this failed load
            inFlight.remove(key, future);
            if (causedByInterruption(e)) {
                // The interruption belongs to this thread only: let the waiters load again
                future.complete(null);
            } else {
                future.completeExceptionally(e);
            }
            throw e;
        } finally {
            inFlight.remove(key, future);
            if (!future.isDone()) {
                // Reached when the loader throws an Error or sneaky-throws a checked exception: never leave waiters
                // blocked. The original throwable still reaches this thread
                future.completeExceptionally(new SecretException("Vault call did not complete"));
            }
        }
    }

    private static boolean causedByInterruption(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof InterruptedException) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param deadline the {@link System#nanoTime()} to stop waiting at; {@code null} waits until the load ends
     */
    private static <V> V await(CompletableFuture<V> future, Long deadline) throws SecretException {
        try {
            return deadline == null
                    ? future.get()
                    : future.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        } catch (TimeoutException e) {
            throw new SecretException("Timed out waiting for a Vault call", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SecretException("Interrupted while waiting for a Vault call", e);
        } catch (ExecutionException e) {
            // A new exception per waiter keeps its own stack trace; the loading thread's failure is the cause
            throw new SecretException(e.getCause().getMessage(), e.getCause());
        }
    }
}
