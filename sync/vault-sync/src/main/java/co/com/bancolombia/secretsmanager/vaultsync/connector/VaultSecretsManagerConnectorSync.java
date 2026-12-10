package co.com.bancolombia.secretsmanager.vaultsync.connector;

import co.com.bancolombia.secretsmanager.api.GenericManager;
import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.commons.utils.GsonUtils;
import co.com.bancolombia.secretsmanager.vault.auth.AuthResponse;
import co.com.bancolombia.secretsmanager.vault.config.VaultSecretsManagerProperties;
import co.com.bancolombia.secretsmanager.vault.secret.SecretResponse;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.LongSupplier;

/**
 * Connector to Vault Secrets Manager for reading secrets.
 */
public class VaultSecretsManagerConnectorSync implements GenericManager {

    private static final String CONTENT_TYPE_HEADER = "Content-Type";
    private static final String AUTH_HEADER = "X-Vault-Token";
    private static final int HTTP_FORBIDDEN = 403;
    private static final String ERROR_TEMPLATE = "Error performing operation with vault: %s";
    /**
     * After a 403, the time that checking the token, logging in again and repeating the read may take together. The
     * read runs while loading the cache, so this also bounds how long the callers waiting for the same secret wait.
     */
    static final Duration RETRY_BUDGET = Duration.ofSeconds(5);


    private final HttpClient httpClient;
    private final VaultSecretsManagerProperties properties;
    private final VaultAuthenticator vaultAuthenticator;
    private final CacheLoading<String, String> cache;
    private final LongSupplier nanoClock;

    public VaultSecretsManagerConnectorSync(HttpClient httpClient,
                                            VaultAuthenticator vaultAuthenticator,
                                            VaultSecretsManagerProperties properties) {
        this(httpClient, vaultAuthenticator, properties, System::nanoTime);
    }

    /**
     * For unit tests: {@code nanoClock} measures the {@link #RETRY_BUDGET}.
     */
    VaultSecretsManagerConnectorSync(HttpClient httpClient,
                                     VaultAuthenticator vaultAuthenticator,
                                     VaultSecretsManagerProperties properties,
                                     LongSupplier nanoClock) {
        this.httpClient = httpClient;
        this.properties = properties;
        this.vaultAuthenticator = vaultAuthenticator;
        this.nanoClock = nanoClock;
        this.cache = new CacheLoading<>(initCache());
    }

    @Override
    public String getSecret(String secretName) throws SecretException {
        return cache.get(secretName, () -> getSecretValue(secretName));
    }

    private String getSecretValue(String secretName) throws SecretException {
        AuthResponse auth = vaultAuthenticator.login();
        HttpResponse<String> httpResponse = send(secretName, auth.getClientToken(), VaultAuthenticator.REQUEST_TIMEOUT);
        if (httpResponse.statusCode() == HTTP_FORBIDDEN) {
            httpResponse = retryIfTokenInvalid(secretName, auth, httpResponse);
        }
        if (httpResponse.statusCode() != 200) {
            throw new SecretException(httpResponse.body());
        }
        SecretResponse secretResponse = GsonUtils.getInstance().stringToModel(httpResponse.body(),
                SecretResponse.class);
        return GsonUtils.getInstance().modelToString(secretResponse.getData().getData());
    }

    /**
     * The token may have expired or been revoked before its cache entry did: if Vault says so, log in again and repeat
     * the read once. The three requests share {@link #RETRY_BUDGET}: each waits at most for what is left of it, and
     * once it runs out, or a request times out, the original 403 is reported.
     */
    private HttpResponse<String> retryIfTokenInvalid(String secretName, AuthResponse rejected,
                                                     HttpResponse<String> forbidden) throws SecretException {
        long deadline = nanoClock.getAsLong() + RETRY_BUDGET.toNanos();
        if (!vaultAuthenticator.discardIfInvalid(rejected, RETRY_BUDGET)) {
            return forbidden;
        }
        try {
            Duration left = timeLeft(deadline);
            if (left.isZero()) {
                return forbidden;
            }
            String token = vaultAuthenticator.login(left).getClientToken();
            left = timeLeft(deadline);
            return left.isZero() ? forbidden : send(secretName, token, left);
        } catch (SecretException e) {
            if (causedByTimeout(e)) {
                return forbidden;
            }
            throw e;
        }
    }

    private static boolean causedByTimeout(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof HttpTimeoutException || cause instanceof TimeoutException) {
                return true;
            }
        }
        return false;
    }

    private Duration timeLeft(long deadline) {
        return Duration.ofNanos(Math.max(0, deadline - nanoClock.getAsLong()));
    }

    private HttpResponse<String> send(String secretName, String token, Duration timeout) throws SecretException {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(this.properties.buildUrl() +
                        properties.getBaseSecrets() + secretName))
                .timeout(timeout)
                .header(CONTENT_TYPE_HEADER, "application/json")
                .header(AUTH_HEADER, token)
                .GET()
                .build();
        try {
            return httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new SecretException(String.format(ERROR_TEMPLATE, Objects.toString(e.getMessage(), e.toString())), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SecretException(String.format(ERROR_TEMPLATE, Objects.toString(e.getMessage(), e.toString())), e);
        }
    }

    @Override
    public <T> T getSecret(String secretName, Class<T> cls) throws SecretException {
        return GsonUtils.getInstance().stringToModel(this.getSecret(secretName), cls);
    }

    private Cache<String, String> initCache() {
        return Caffeine.newBuilder()
                .maximumSize(properties.getSecretsCacheProperties().getMaxSize())
                .expireAfterWrite(properties.getSecretsCacheProperties().getExpireAfter(), TimeUnit.SECONDS)
                .build();
    }

}
