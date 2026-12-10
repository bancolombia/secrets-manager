package co.com.bancolombia.secretsmanager.connector;

import co.com.bancolombia.secretsmanager.api.GenericManagerAsync;
import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.commons.utils.GsonUtils;
import co.com.bancolombia.secretsmanager.vault.auth.AuthResponse;
import co.com.bancolombia.secretsmanager.vault.config.VaultSecretsManagerProperties;
import co.com.bancolombia.secretsmanager.vault.secret.SecretResponse;
import com.github.benmanes.caffeine.cache.AsyncCache;
import com.github.benmanes.caffeine.cache.Caffeine;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

/**
 * Connector to Vault Secrets Manager for reading secrets asynchronously.
 */
public class VaultSecretsManagerConnectorAsync implements GenericManagerAsync {

    private static final Logger logger = Logger.getLogger("connector.VaultSecretsManagerConnectorAsync");
    private static final String CONTENT_TYPE_HEADER = "Content-Type";
    private static final String AUTH_HEADER = "X-Vault-Token";
    private static final int HTTP_FORBIDDEN = 403;
    /** After a 403, the time that checking the token, logging in again and repeating the read may take together. */
    static final Duration RETRY_BUDGET = Duration.ofSeconds(5);

    private final HttpClient httpClient;
    private final VaultSecretsManagerProperties properties;
    private final VaultAuthenticator vaultAuthenticator;
    private final AsyncCache<String, String> cache;
    private final Duration retryBudget;

    public VaultSecretsManagerConnectorAsync(HttpClient httpClient,
                                             VaultAuthenticator vaultAuthenticator,
                                             VaultSecretsManagerProperties properties) {
        this(httpClient, vaultAuthenticator, properties, RETRY_BUDGET);
    }

    /**
     * For unit tests: {@code retryBudget} replaces {@link #RETRY_BUDGET}.
     */
    VaultSecretsManagerConnectorAsync(HttpClient httpClient,
                                      VaultAuthenticator vaultAuthenticator,
                                      VaultSecretsManagerProperties properties,
                                      Duration retryBudget) {
        this.httpClient = httpClient;
        this.properties = properties;
        this.vaultAuthenticator = vaultAuthenticator;
        this.retryBudget = retryBudget;
        this.cache = initCache();
    }

    @Override
    public Mono<String> getSecret(String secretName) throws SecretException {
        return Mono.fromFuture(cache.get(secretName,
                (s, executor) -> getSecretValue(secretName).toFuture().toCompletableFuture()));
    }

    private Mono<String> getSecretValue(String secretName) {
        return vaultAuthenticator.login()
                .flatMap(auth -> send(secretName, auth)
                        .flatMap(httpResponse -> retryIfTokenInvalid(secretName, auth, httpResponse)))
                .flatMap(httpResponse -> {
                    if (httpResponse.statusCode() != 200) {
                        return Mono.error(() -> new SecretException(httpResponse.body()));
                    } else {
                        return Mono.just(GsonUtils.getInstance().stringToModel(httpResponse.body(),
                                SecretResponse.class));
                    }
                })
                .map(data -> GsonUtils.getInstance().modelToString(data.getData().getData()))
                .onErrorMap(e -> !(e instanceof SecretException), e -> new SecretException(e.getMessage(), e))
                .doOnError(err -> logger.severe("Error retrieving secret from vault: " + err.getMessage()));
    }

    private Mono<HttpResponse<String>> retryIfTokenInvalid(String secretName, AuthResponse auth,
                                                           HttpResponse<String> httpResponse) {
        if (httpResponse.statusCode() != HTTP_FORBIDDEN) {
            return Mono.just(httpResponse);
        }
        // The token may have expired or been revoked before its cache entry did: if so, log in again once. If that
        // takes longer than RETRY_BUDGET, the original 403 is reported (a login shared with other callers goes on)
        return vaultAuthenticator.discardIfInvalid(auth)
                .flatMap(discarded -> Boolean.TRUE.equals(discarded)
                        ? vaultAuthenticator.login().flatMap(newAuth -> send(secretName, newAuth))
                        : Mono.just(httpResponse))
                .timeout(retryBudget, Mono.just(httpResponse));
    }

    private Mono<HttpResponse<String>> send(String secretName, AuthResponse auth) {
        return Mono.fromSupplier(() ->
                        HttpRequest.newBuilder()
                                .uri(URI.create(this.properties.buildUrl() +
                                        properties.getBaseSecrets() + secretName))
                                .timeout(Duration.ofSeconds(5))
                                .header(CONTENT_TYPE_HEADER, "application/json")
                                .header(AUTH_HEADER, auth.getClientToken())
                                .GET()
                                .build())
                .flatMap(request -> Mono.fromFuture(httpClient.sendAsync(request,
                        HttpResponse.BodyHandlers.ofString())));
    }

    @Override
    public <T> Mono<T> getSecret(String secretName, Class<T> cls) throws SecretException {
        return this.getSecret(secretName)
                .map(secret -> GsonUtils.getInstance().stringToModel(secret, cls))
                .onErrorMap(e -> !(e instanceof SecretException), e -> new SecretException(e.getMessage(), e));
    }

    private AsyncCache<String, String> initCache() {
        return Caffeine.newBuilder()
                .maximumSize(properties.getSecretsCacheProperties().getMaxSize())
                .expireAfterWrite(properties.getSecretsCacheProperties().getExpireAfter(), TimeUnit.SECONDS)
                .buildAsync();
    }

}
