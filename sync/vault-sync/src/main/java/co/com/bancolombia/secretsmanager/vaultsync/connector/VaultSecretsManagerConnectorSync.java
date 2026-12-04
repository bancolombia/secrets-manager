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
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

/**
 * Connector to Vault Secrets Manager for reading secrets.
 */
public class VaultSecretsManagerConnectorSync implements GenericManager {

    private static final String CONTENT_TYPE_HEADER = "Content-Type";
    private static final String AUTH_HEADER = "X-Vault-Token";
    private static final int HTTP_FORBIDDEN = 403;
    private static final String ERROR_TEMPLATE = "Error performing operation with vault: %s";


    private final HttpClient httpClient;
    private final VaultSecretsManagerProperties properties;
    private final VaultAuthenticator vaultAuthenticator;
    private final CacheLoading<String, String> cache;

    public VaultSecretsManagerConnectorSync(HttpClient httpClient,
                                            VaultAuthenticator vaultAuthenticator,
                                            VaultSecretsManagerProperties properties) {
        this.httpClient = httpClient;
        this.properties = properties;
        this.vaultAuthenticator = vaultAuthenticator;
        this.cache = new CacheLoading<>(initCache());
    }

    @Override
    public String getSecret(String secretName) throws SecretException {
        return cache.get(secretName, () -> getSecretValue(secretName));
    }

    private String getSecretValue(String secretName) throws SecretException {
        AuthResponse auth = vaultAuthenticator.login();
        HttpResponse<String> httpResponse = send(secretName, auth.getClientToken());
        if (httpResponse.statusCode() == HTTP_FORBIDDEN && vaultAuthenticator.discardIfInvalid(auth)) {
            // Vault says the token expired or was revoked before its cache entry did: log in again once
            httpResponse = send(secretName, vaultAuthenticator.login().getClientToken());
        }
        if (httpResponse.statusCode() != 200) {
            throw new SecretException(httpResponse.body());
        }
        SecretResponse secretResponse = GsonUtils.getInstance().stringToModel(httpResponse.body(),
                SecretResponse.class);
        return GsonUtils.getInstance().modelToString(secretResponse.getData().getData());
    }

    private HttpResponse<String> send(String secretName, String token) throws SecretException {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(this.properties.buildUrl() +
                        properties.getBaseSecrets() + secretName))
                .timeout(Duration.ofSeconds(5))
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
