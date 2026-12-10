package co.com.bancolombia.secretsmanager.vaultsync.connector;

import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.commons.utils.GsonUtils;
import co.com.bancolombia.secretsmanager.vault.K8sTokenReader;
import co.com.bancolombia.secretsmanager.vault.auth.AuthResponse;
import co.com.bancolombia.secretsmanager.vault.auth.K8sAuth;
import co.com.bancolombia.secretsmanager.vault.auth.RecentLogin;
import co.com.bancolombia.secretsmanager.vault.auth.RoleAuth;
import co.com.bancolombia.secretsmanager.vault.auth.TokenCacheTime;
import co.com.bancolombia.secretsmanager.vault.config.VaultSecretsManagerProperties;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Expiry;
import com.github.benmanes.caffeine.cache.Ticker;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.reflect.TypeToken;

import java.io.IOException;
import java.lang.reflect.Type;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.logging.Logger;

/**
 * Class in charge of authenticating with vault
 */
public class VaultAuthenticator {
    private static final Logger logger = Logger.getLogger("connector.VaultAuthenticator");
    private static final String CONTENT_TYPE_HEADER = "Content-Type";

    private static final String ERROR_TEMPLATE = "Error performing operation with vault: %s";
    private static final String TOKEN_HEADER = "X-Vault-Token";
    private static final String LOOKUP_SELF_PATH = "/auth/token/lookup-self"; // NOSONAR
    private static final int HTTP_FORBIDDEN = 403;
    /** Timeout for the response headers of each request to Vault, unless the caller gives a shorter one. */
    static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(5);
    private static final String LOOKUP_FAILED = "Could not ask Vault whether the token is valid, so it is kept: ";
    private static final String DISCARD_WARNING = "Vault answered 403 to auth/token/lookup-self, so the cached "
            + "token is treated as invalid and Vault is asked for a new one. If the token is valid but its policies "
            + "do not allow lookup-self, a denied read logs in again at most once every "
            + RecentLogin.MIN_AGE_TO_DISCARD.toSeconds() + " s";

    private final HttpClient httpClient;
    private final VaultSecretsManagerProperties properties;
    private final CacheLoading<String, AuthResponse> cache;
    private final K8sTokenReader k8sTokenReader;
    private final Gson gson = new Gson();
    private final Type mapType = new TypeToken<Map<String, String>>() {}.getType();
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
        this.cache = new CacheLoading<>(initCache());
    }

    /**
     * Performs the login process with vault. If a token is provided, it will be used. If not, it will try to log in
     * with the role_id and secret_id. If not, it will try to log in with k8s.
     * @return the authentication response with the client token.
     * @throws SecretException if no authentication method is configured, the Kubernetes token cannot be read
     *                         or Vault rejects the login request
     */
    public AuthResponse login() throws SecretException {
        return login(REQUEST_TIMEOUT, null);
    }

    /**
     * Same as {@link #login()}, but takes at most {@code timeout}: it is the timeout of the login request when this
     * call sends it, and the longest wait for a login that another caller already started.
     * @param timeout how long to wait for the response headers of the login request, or for another caller's login
     * @return the authentication response with the client token.
     * @throws SecretException if no authentication method is configured, the Kubernetes token cannot be read,
     *                         Vault rejects the login request, or the wait for another caller's login runs out (then
     *                         its cause is a {@link java.util.concurrent.TimeoutException})
     */
    public AuthResponse login(Duration timeout) throws SecretException {
        return login(timeout, timeout);
    }

    private AuthResponse login(Duration requestTimeout, Duration maxWait) throws SecretException {
        AuthResponse response = useTokenIfProvided();
        if (response == null) {
            response = loginWithRoleId(requestTimeout, maxWait);
        }
        if (response == null) {
            response = loginK8s(requestTimeout, maxWait);
        }
        if (response == null) {
            throw new SecretException("Could not perform login with vault. Please check your configuration");
        }
        return response;
    }

    /**
     * Called when Vault rejects a request with 403, which it answers both for an invalid token and for a policy that
     * denies the path. Asks Vault whether the token is still valid and, only if it is not, drops it so the next
     * {@link #login()} gets a new one. A token that another caller already replaced is left alone. The check calls
     * {@code auth/token/lookup-self}, which Vault's {@code default} policy allows; a token without that permission
     * is treated as invalid. So that such a token does not log in again on every denied read, a token obtained less
     * than {@link RecentLogin#MIN_AGE_TO_DISCARD} ago is kept without asking Vault.
     * @param rejected the response {@link #login()} returned for the token of the rejected request
     * @param timeout  how long to wait for the response headers of {@code lookup-self}
     * @return {@code true} if the token was invalid and a new login can replace it; {@code false} if the token is
     *         still valid, was obtained recently, Vault could not tell, or it is the configured one
     * @throws SecretException if the thread is interrupted while asking Vault
     */
    public boolean discardIfInvalid(AuthResponse rejected, Duration timeout) throws SecretException {
        if (properties.isTokenProvided() || recentLogin.isRecent(rejected.getClientToken())
                || !isTokenRejected(rejected.getClientToken(), timeout)) {
            return false;
        }
        logger.warning(DISCARD_WARNING);
        if (properties.isRoleCredentialsProvided()) {
            cache.invalidate(properties.getRoleId(), rejected);
        }
        if (properties.isRoleNameForK8sProvided()) {
            cache.invalidate(properties.getVaultRoleForK8sAuth(), rejected);
        }
        return true;
    }

    /**
     * Only a 403 from {@code lookup-self} means the token is invalid. Any other answer, or no answer, keeps the token,
     * so the caller reports the original 403. An interruption is reported as such, so the cache loads again.
     */
    private boolean isTokenRejected(String token, Duration timeout) throws SecretException {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(this.properties.buildUrl() + LOOKUP_SELF_PATH))
                .timeout(timeout)
                .header(TOKEN_HEADER, token)
                .GET()
                .build();
        try {
            return httpClient.send(request, HttpResponse.BodyHandlers.discarding()).statusCode() == HTTP_FORBIDDEN;
        } catch (IOException | RuntimeException e) {
            logger.fine(() -> LOOKUP_FAILED + e);
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SecretException(String.format(ERROR_TEMPLATE, Objects.toString(e.getMessage(), e.toString())), e);
        }
    }

    private AuthResponse useTokenIfProvided() {
        if (properties.isTokenProvided()) {
            return AuthResponse.builder()
                    .clientToken(properties.getToken())
                    .build();
        }
        return null;
    }

    private AuthResponse loginWithRoleId(Duration requestTimeout, Duration maxWait) throws SecretException {
        AuthResponse response = null;
        if (properties.isRoleCredentialsProvided()) {
            response = cache.get(properties.getRoleId(), () -> performLoginByRoleId(requestTimeout), maxWait);
        }
        return response;
    }

    private AuthResponse loginK8s(Duration requestTimeout, Duration maxWait) throws SecretException {
        AuthResponse response = null;
        if (properties.isRoleNameForK8sProvided()) {
            response = cache.get(properties.getVaultRoleForK8sAuth(), () -> performLoginWithK8s(requestTimeout),
                    maxWait);
        }
        return response;
    }

    private AuthResponse performLoginByRoleId(Duration timeout) throws SecretException {
        return doCallAuthApi(
                HttpRequest.newBuilder()
                        .uri(URI.create(this.properties.buildUrl() + properties.getAppRoleAuthPath()))
                        .timeout(timeout)
                        .header(CONTENT_TYPE_HEADER, "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(
                                gson.toJson(RoleAuth.builder()
                                        .roleId(properties.getRoleId())
                                        .secretId(properties.getSecretId())
                                        .build())
                        ))
                        .build()
        );
    }

    private AuthResponse performLoginWithK8s(Duration timeout) throws SecretException {
        String k8sToken = k8sTokenReader.getKubernetesServiceAccountToken();
        return doCallAuthApi(
                HttpRequest.newBuilder()
                        .uri(URI.create(this.properties.buildUrl() + properties.getK8sAuthPath()))
                        .timeout(timeout)
                        .header(CONTENT_TYPE_HEADER, "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(
                                gson.toJson(K8sAuth.builder()
                                        .jwt(k8sToken)
                                        .role(properties.getVaultRoleForK8sAuth())
                                        .build())
                        ))
                        .build()
        );
    }

    private AuthResponse doCallAuthApi(HttpRequest request) throws SecretException {
        try {
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                throw new SecretException(String.format(ERROR_TEMPLATE, response.body()));
            }
            JsonObject bodyJson = GsonUtils.getInstance().stringToModel(response.body(), JsonObject.class);
            JsonObject authPart = bodyJson.getAsJsonObject("auth");
            AuthResponse auth = AuthResponse.builder()
                    .clientToken(authPart.get("client_token").getAsString())
                    .accessor(authPart.get("accessor").getAsString())
                    .leaseDuration(authPart.get("lease_duration").getAsLong())
                    .renewable(authPart.get("renewable").getAsBoolean())
                    .metadata(gson.fromJson(authPart.get("metadata").toString(), mapType))
                    .build();
            recentLogin.remember(auth.getClientToken());
            return auth;
        } catch (IOException e) {
            throw new SecretException(String.format(ERROR_TEMPLATE, Objects.toString(e.getMessage(), e.toString())), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SecretException(String.format(ERROR_TEMPLATE, Objects.toString(e.getMessage(), e.toString())), e);
        }
    }

    private Cache<String, AuthResponse> initCache() {
        long maxSeconds = TokenCacheTime.requireValidMax(properties.getAuthCacheProperties().getExpireAfter());
        return Caffeine.newBuilder()
                .ticker(ticker)
                .maximumSize(properties.getAuthCacheProperties().getMaxSize())
                .expireAfter(Expiry.creating((String key, AuthResponse auth) -> TokenCacheTime.of(auth, maxSeconds)))
                .build();
    }

}
