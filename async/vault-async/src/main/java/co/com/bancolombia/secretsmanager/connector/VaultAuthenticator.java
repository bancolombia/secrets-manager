package co.com.bancolombia.secretsmanager.connector;

import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.commons.utils.GsonUtils;
import co.com.bancolombia.secretsmanager.vault.K8sTokenReader;
import co.com.bancolombia.secretsmanager.vault.auth.AuthResponse;
import co.com.bancolombia.secretsmanager.vault.auth.K8sAuth;
import co.com.bancolombia.secretsmanager.vault.auth.RecentLogin;
import co.com.bancolombia.secretsmanager.vault.auth.RoleAuth;
import co.com.bancolombia.secretsmanager.vault.auth.TokenCacheTime;
import co.com.bancolombia.secretsmanager.vault.config.VaultSecretsManagerProperties;
import com.github.benmanes.caffeine.cache.AsyncCache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Expiry;
import com.github.benmanes.caffeine.cache.Ticker;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.reflect.TypeToken;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.lang.reflect.Type;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Logger;

/**
 * Class in charge of authenticating with vault
 */
public class VaultAuthenticator {
    private final Logger logger = Logger.getLogger("connector.VaultAuthenticator");
    private static final String CONTENT_TYPE_HEADER = "Content-Type";
    private static final String TOKEN_HEADER = "X-Vault-Token";
    private static final String LOOKUP_SELF_PATH = "/auth/token/lookup-self"; // NOSONAR
    private static final int HTTP_FORBIDDEN = 403;
    private static final String LOOKUP_FAILED = "Could not ask Vault whether the token is valid, so it is kept: ";
    private static final String DISCARD_WARNING = "Vault answered 403 to auth/token/lookup-self, so the cached "
            + "token is treated as invalid and Vault is asked for a new one. If the token is valid but its policies "
            + "do not allow lookup-self, a denied read logs in again at most once every "
            + RecentLogin.MIN_AGE_TO_DISCARD.toSeconds() + " s";
    private final HttpClient httpClient;
    private final VaultSecretsManagerProperties properties;
    private final AsyncCache<String, AuthResponse> cache;
    private final K8sTokenReader k8sTokenReader;
    private final Gson gson = new Gson();
    private final Type mapType = new TypeToken<Map<String, String>>() {
    }.getType();

    private final Ticker ticker;
    private final RecentLogin recentLogin;

    public VaultAuthenticator(HttpClient httpClient,
                              VaultSecretsManagerProperties properties,
                              K8sTokenReader k8sTokenReader) {
        this(httpClient, properties, k8sTokenReader, Ticker.systemTicker());
    }

    /**
     * For unit tests: {@code ticker} drives the token cache expiration and the age of the last login.
     */
    VaultAuthenticator(HttpClient httpClient,
                       VaultSecretsManagerProperties properties,
                       K8sTokenReader k8sTokenReader,
                       Ticker ticker) {
        this.httpClient = httpClient;
        this.properties = properties;
        this.k8sTokenReader = k8sTokenReader;
        this.ticker = ticker;
        this.recentLogin = new RecentLogin(ticker::read);
        this.cache = initCache();
    }

    /**
     * Performs the login process with vault. If a token is provided, it will be used. If not, it will try to log in
     * with the role_id and secret_id. If not, it will try to log in with k8s.
     *
     * @return the authentication response with the client token.
     */
    public Mono<AuthResponse> login() {
        return useTokenIfProvided()
                .switchIfEmpty(loginWithRoleId())
                .switchIfEmpty(loginK8s())
                .switchIfEmpty(Mono.defer(() -> Mono.error(
                        new SecretException("Could not perform login with vault. Please check your configuration")
                )))
                .onErrorMap(e -> !(e instanceof SecretException), e -> new SecretException(e.getMessage(), e));
    }

    /**
     * Called when Vault rejects a request with 403, which it answers both for an invalid token and for a policy that
     * denies the path. Asks Vault whether the token is still valid and, only if it is not, drops it so the next
     * {@link #login()} gets a new one. A token that another caller already replaced is left alone. The check calls
     * {@code auth/token/lookup-self}, which Vault's {@code default} policy allows; a token without that permission
     * is treated as invalid. So that such a token does not log in again on every denied read, a token obtained less
     * than {@link RecentLogin#MIN_AGE_TO_DISCARD} ago is kept without asking Vault.
     *
     * @param rejected the response {@link #login()} emitted for the token of the rejected request
     * @return {@code true} if the token was invalid and a new login can replace it; {@code false} if the token is
     *         still valid, was obtained recently, Vault could not tell, or it is the configured one
     */
    public Mono<Boolean> discardIfInvalid(AuthResponse rejected) {
        if (properties.isTokenProvided() || recentLogin.isRecent(rejected.getClientToken())) {
            return Mono.just(false);
        }
        return isTokenRejected(rejected.getClientToken())
                .filter(Boolean::booleanValue)
                .map(invalid -> {
                    logger.warning(DISCARD_WARNING);
                    if (properties.isRoleCredentialsProvided()) {
                        removeIfSettledTo(properties.getRoleId(), rejected);
                    }
                    if (properties.isRoleNameForK8sProvided()) {
                        removeIfSettledTo(properties.getVaultRoleForK8sAuth(), rejected);
                    }
                    return true;
                })
                .defaultIfEmpty(false);
    }

    /**
     * Only a 403 from {@code lookup-self} means the token is invalid. Any other answer, or no answer, keeps the token,
     * so the caller reports the original 403.
     */
    private Mono<Boolean> isTokenRejected(String token) {
        return Mono.fromSupplier(() ->
                        HttpRequest.newBuilder()
                                .uri(URI.create(this.properties.buildUrl() + LOOKUP_SELF_PATH))
                                .timeout(Duration.ofSeconds(5))
                                .header(TOKEN_HEADER, token)
                                .GET()
                                .build())
                .flatMap(request -> Mono.fromFuture(httpClient.sendAsync(request,
                        HttpResponse.BodyHandlers.discarding())))
                .map(response -> response.statusCode() == HTTP_FORBIDDEN)
                .doOnError(e -> logger.fine(() -> LOOKUP_FAILED + e))
                .onErrorReturn(false);
    }

    /**
     * Removes the entry of {@code key} only while it holds a completed {@code rejected}. Unlike the synchronous view's
     * {@code remove(key, value)}, it never waits for a login in progress, so it does not block the calling thread.
     */
    private void removeIfSettledTo(String key, AuthResponse rejected) {
        CompletableFuture<AuthResponse> current = cache.asMap().get(key);
        if (current != null && current.isDone() && !current.isCompletedExceptionally()
                && rejected.equals(current.getNow(null))) {
            cache.asMap().remove(key, current);
        }
    }

    private Mono<AuthResponse> useTokenIfProvided() {
        return Mono.just(properties.isTokenProvided())
                .filter(c -> c)
                .map(c -> AuthResponse.builder()
                        .clientToken(properties.getToken())
                        .build());
    }

    private Mono<AuthResponse> loginWithRoleId() {
        return Mono.just(properties.isRoleCredentialsProvided())
                .filter(c -> c)
                .flatMap(c -> Mono.fromFuture(cache.get(properties.getRoleId(),
                        (s, executor) -> performLoginByRoleId().toFuture().toCompletableFuture()), true));
    }

    private Mono<AuthResponse> loginK8s() {
        return Mono.just(properties.isRoleNameForK8sProvided())
                .filter(c -> c)
                .flatMap(c -> Mono.fromFuture(cache.get(properties.getVaultRoleForK8sAuth(),
                        (s, executor) -> performLoginWithK8s().toFuture().toCompletableFuture()), true));
    }

    private Mono<AuthResponse> performLoginByRoleId() {
        return Mono.fromSupplier(() ->
                        HttpRequest.newBuilder()
                                .uri(URI.create(this.properties.buildUrl() + properties.getAppRoleAuthPath()))
                                .timeout(Duration.ofSeconds(5))
                                .header(CONTENT_TYPE_HEADER, "application/json")
                                .POST(HttpRequest.BodyPublishers.ofString(
                                        gson.toJson(RoleAuth.builder()
                                                .roleId(properties.getRoleId())
                                                .secretId(properties.getSecretId())
                                                .build())
                                ))
                                .build()
                )
                .flatMap(this::doCallAuthApi)
                .doOnSuccess(authResponse ->
                        logger.info("Successfully authenticated via role_id with vault")
                );
    }

    private Mono<AuthResponse> performLoginWithK8s() {
        return Mono.fromCallable(k8sTokenReader::getKubernetesServiceAccountToken)
                .flatMap(token -> Mono.fromSupplier(() ->
                        HttpRequest.newBuilder()
                                .uri(URI.create(this.properties.buildUrl() + properties.getK8sAuthPath()))
                                .timeout(Duration.ofSeconds(5))
                                .header(CONTENT_TYPE_HEADER, "application/json")
                                .POST(HttpRequest.BodyPublishers.ofString(
                                        gson.toJson(K8sAuth.builder()
                                                .jwt(token)
                                                .role(properties.getVaultRoleForK8sAuth())
                                                .build())
                                ))
                                .build()
                ))
                .flatMap(this::doCallAuthApi)
                .doOnSuccess(authResponse ->
                        logger.info("Successfully authenticated via k8s with vault")
                )
                .subscribeOn(Schedulers.boundedElastic());
    }

    private Mono<AuthResponse> doCallAuthApi(HttpRequest request) {
        return Mono.fromFuture(httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString()))
                .flatMap(response -> response.statusCode() == 200 ?
                        Mono.just(response) :
                        Mono.error(() -> new SecretException("Error performing operation with vault: " + response.body())))
                .map(HttpResponse::body)
                .map(body -> GsonUtils.getInstance().stringToModel(body, JsonObject.class))
                .map(map -> map.getAsJsonObject("auth"))
                .map(auth -> AuthResponse.builder()
                        .clientToken(auth.get("client_token").getAsString())
                        .accessor(auth.get("accessor").getAsString())
                        .leaseDuration(auth.get("lease_duration").getAsLong())
                        .renewable(auth.get("renewable").getAsBoolean())
                        .metadata(gson.fromJson(auth.get("metadata").toString(), mapType))
                        .build())
                .doOnNext(auth -> recentLogin.remember(auth.getClientToken()))
                .doOnError(err -> logger.severe("Error performing operation with vault: " + err.getMessage()));
    }

    private AsyncCache<String, AuthResponse> initCache() {
        long maxSeconds = TokenCacheTime.requireValidMax(properties.getAuthCacheProperties().getExpireAfter());
        return Caffeine.newBuilder()
                .ticker(ticker)
                .maximumSize(properties.getAuthCacheProperties().getMaxSize())
                .expireAfter(Expiry.creating((String key, AuthResponse auth) -> TokenCacheTime.of(auth, maxSeconds)))
                .buildAsync();
    }

}
