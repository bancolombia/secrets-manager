package co.com.bancolombia.secretsmanager.connector;

import co.com.bancolombia.secretsmanager.vault.K8sTokenReader;
import co.com.bancolombia.secretsmanager.vault.auth.AuthResponse;
import co.com.bancolombia.secretsmanager.vault.config.VaultSecretsManagerProperties;
import lombok.SneakyThrows;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import reactor.core.Disposable;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.util.concurrent.CompletableFuture;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Concurrent callers share one cached future per secret and per login. A caller that cancels must not cancel it for
 * the others. Vault answers with a future the test completes by hand, so the order of events is fixed.
 */
class VaultCacheCancellationTest {

    private static final String SECRET_RESPONSE = """
            {"data": {"data": {"user": "jhon", "password": "secret"}, "metadata": {"version": 1}}}""";
    private static final String LOGIN_RESPONSE = """
            {"auth": {"client_token": "hvs.dummytoken", "accessor": "accessor.dummy",
              "lease_duration": 600, "renewable": true, "metadata": {"role_name": "my-role"}}}""";

    @SneakyThrows
    @Test
    void shouldDeliverSecretToOtherCallersWhenOneCallerCancels() {
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(8200)
                .ssl(false)
                .token("hvs.dummy")
                .build();
        CompletableFuture<HttpResponse<String>> pending = new CompletableFuture<>();
        HttpClient httpClient = pendingHttpClient(pending);
        VaultAuthenticator authenticator = mock(VaultAuthenticator.class);
        when(authenticator.login()).thenReturn(Mono.just(AuthResponse.builder().clientToken("hvs.dummy").build()));
        VaultSecretsManagerConnectorAsync connector =
                new VaultSecretsManagerConnectorAsync(httpClient, authenticator, properties);

        Disposable cancelledCaller = connector.getSecret("/path1/foo/bar").subscribe();

        StepVerifier.create(connector.getSecret("/path1/foo/bar"))
                .then(cancelledCaller::dispose)
                .then(() -> pending.complete(okResponse(SECRET_RESPONSE)))
                .expectNextMatches(secret -> secret.contains("jhon"))
                .verifyComplete();
        verifySingleCall(httpClient);
    }

    @Test
    void shouldShareRoleIdLoginWhenOneCallerCancels() {
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(8200)
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxx")
                .build();
        CompletableFuture<HttpResponse<String>> pending = new CompletableFuture<>();
        HttpClient httpClient = pendingHttpClient(pending);

        assertLoginSurvivesCancelledCaller(new VaultAuthenticator(httpClient, properties, new K8sTokenReader()),
                httpClient, pending);
    }

    @SneakyThrows
    @Test
    void shouldShareK8sLoginWhenOneCallerCancels() {
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(8200)
                .token(null)
                .vaultRoleForK8sAuth("xxxxxxxxxx")
                .build();
        CompletableFuture<HttpResponse<String>> pending = new CompletableFuture<>();
        HttpClient httpClient = pendingHttpClient(pending);
        K8sTokenReader k8sTokenReader = mock(K8sTokenReader.class);
        when(k8sTokenReader.getKubernetesServiceAccountToken()).thenReturn("ey...");

        assertLoginSurvivesCancelledCaller(new VaultAuthenticator(httpClient, properties, k8sTokenReader),
                httpClient, pending);
    }

    private void assertLoginSurvivesCancelledCaller(VaultAuthenticator vaultAuthenticator, HttpClient httpClient,
                                                    CompletableFuture<HttpResponse<String>> pending) {
        Disposable cancelledCaller = vaultAuthenticator.login().subscribe();

        StepVerifier.create(vaultAuthenticator.login())
                .then(cancelledCaller::dispose)
                .then(() -> pending.complete(okResponse(LOGIN_RESPONSE)))
                .expectNextMatches(authResponse -> "hvs.dummytoken".equals(authResponse.getClientToken()))
                .verifyComplete();
        verifySingleCall(httpClient);
    }

    private static HttpClient pendingHttpClient(CompletableFuture<HttpResponse<String>> pending) {
        HttpClient httpClient = mock(HttpClient.class);
        when(httpClient.sendAsync(Mockito.any(), Mockito.<HttpResponse.BodyHandler<String>>any()))
                .thenReturn(pending);
        return httpClient;
    }

    private static void verifySingleCall(HttpClient httpClient) {
        verify(httpClient, times(1)).sendAsync(Mockito.any(), Mockito.<HttpResponse.BodyHandler<String>>any());
    }

    @SuppressWarnings("unchecked")
    private static HttpResponse<String> okResponse(String body) {
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(200);
        when(response.body()).thenReturn(body);
        return response;
    }
}
