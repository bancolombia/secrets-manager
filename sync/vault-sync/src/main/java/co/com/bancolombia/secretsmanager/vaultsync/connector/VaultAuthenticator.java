package co.com.bancolombia.secretsmanager.vaultsync.connector;

import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.commons.utils.GsonUtils;
import co.com.bancolombia.secretsmanager.vault.K8sTokenReader;
import co.com.bancolombia.secretsmanager.vault.auth.AuthResponse;
import co.com.bancolombia.secretsmanager.vault.auth.K8sAuth;
import co.com.bancolombia.secretsmanager.vault.auth.RoleAuth;
import co.com.bancolombia.secretsmanager.vault.auth.TokenCacheTime;
import co.com.bancolombia.secretsmanager.vault.config.VaultSecretsManagerProperties;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Expiry;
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

/**
 * Class in charge of authenticating with vault
 */
public class VaultAuthenticator {
    private static final String CONTENT_TYPE_HEADER = "Content-Type";

    private static final String ERROR_TEMPLATE = "Error performing operation with vault: %s";
    private static final String TOKEN_HEADER = "X-Vault-Token";
    private static final String LOOKUP_SELF_PATH = "/auth/token/lookup-self"; // NOSONAR
    private static final int HTTP_FORBIDDEN = 403;

    private final HttpClient httpClient;
    private final VaultSecretsManagerProperties properties;
    private final CacheLoading<String, AuthResponse> cache;
    private final K8sTokenReader k8sTokenReader;
    private final Gson gson = new Gson();
    private final Type mapType = new TypeToken<Map<String, String>>() {}.getType();

    public VaultAuthenticator(HttpClient httpClient,
                              VaultSecretsManagerProperties properties,
                              K8sTokenReader k8sTokenReader) {
        this.httpClient = httpClient;
        this.properties = properties;
        this.k8sTokenReader = k8sTokenReader;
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
        AuthResponse response = useTokenIfProvided();
        if (response == null) {
            response = loginWithRoleId();
        }
        if (response == null) {
            response = loginK8s();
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
     * is treated as invalid, so every 403 makes it log in again.
     * @param rejected the response {@link #login()} returned for the token of the rejected request
     * @return {@code true} if the token was invalid and a new login can replace it; {@code false} if the token is
     *         still valid, Vault could not tell, or it is the configured one
     */
    public boolean discardIfInvalid(AuthResponse rejected) {
        if (properties.isTokenProvided() || !isTokenRejected(rejected.getClientToken())) {
            return false;
        }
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
     * so the caller reports the original 403.
     */
    private boolean isTokenRejected(String token) {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(this.properties.buildUrl() + LOOKUP_SELF_PATH))
                .timeout(Duration.ofSeconds(5))
                .header(TOKEN_HEADER, token)
                .GET()
                .build();
        try {
            return httpClient.send(request, HttpResponse.BodyHandlers.discarding()).statusCode() == HTTP_FORBIDDEN;
        } catch (IOException e) {
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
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

    private AuthResponse loginWithRoleId() throws SecretException {
        AuthResponse response = null;
        if (properties.isRoleCredentialsProvided()) {
            response = cache.get(properties.getRoleId(), this::performLoginByRoleId);
        }
        return response;
    }

    private AuthResponse loginK8s() throws SecretException {
        AuthResponse response = null;
        if (properties.isRoleNameForK8sProvided()) {
            response = cache.get(properties.getVaultRoleForK8sAuth(), this::performLoginWithK8s);
        }
        return response;
    }

    private AuthResponse performLoginByRoleId() throws SecretException {
        return doCallAuthApi(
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
        );
    }

    private AuthResponse performLoginWithK8s() throws SecretException {
        String k8sToken = k8sTokenReader.getKubernetesServiceAccountToken();
        return doCallAuthApi(
                HttpRequest.newBuilder()
                        .uri(URI.create(this.properties.buildUrl() + properties.getK8sAuthPath()))
                        .timeout(Duration.ofSeconds(5))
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
            return AuthResponse.builder()
                    .clientToken(authPart.get("client_token").getAsString())
                    .accessor(authPart.get("accessor").getAsString())
                    .leaseDuration(authPart.get("lease_duration").getAsLong())
                    .renewable(authPart.get("renewable").getAsBoolean())
                    .metadata(gson.fromJson(authPart.get("metadata").toString(), mapType))
                    .build();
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
                .maximumSize(properties.getAuthCacheProperties().getMaxSize())
                .expireAfter(Expiry.creating((String key, AuthResponse auth) -> TokenCacheTime.of(auth, maxSeconds)))
                .build();
    }

}
