package co.com.bancolombia.secretsmanager.connector;

import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.vault.K8sTokenReader;
import co.com.bancolombia.secretsmanager.vault.auth.AuthResponse;
import co.com.bancolombia.secretsmanager.vault.auth.RecentLogin;
import co.com.bancolombia.secretsmanager.vault.config.VaultSecretsManagerProperties;
import lombok.SneakyThrows;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.test.StepVerifier;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class VaulAuthenticatorTest {

    /** Drives the token cache expiration and the age of the last login. */
    private final AtomicLong now = new AtomicLong();

    @SneakyThrows
    @Test
    void testAuthenticateWithRoleIdAndSecretId() {
        MockWebServer server = new MockWebServer();

        MockResponse response = new MockResponse()
                .addHeader("Content-Type", "application/json")
                .setBody(buildSuccessAuthResponse());
        server.enqueue(response);
        server.start();

        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(server.getPort())
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxxx")
                .build();

        VaultSecretManagerConfigurator configurator = VaultSecretManagerConfigurator.builder()
                .withProperties(properties)
                .build();

        VaultAuthenticator vaultAuthenticator = configurator.getVaultAuthenticator();

        StepVerifier.create(vaultAuthenticator.login())
                .expectSubscription()
                .expectNextMatches(authResponse -> {
                    assertEquals("hvs.dummytoken", authResponse.getClientToken());
                    return true;
                })
                .verifyComplete();

        assertEquals("/v1/auth/approle/login", server.takeRequest().getPath());

        server.shutdown();
    }

    @SneakyThrows
    @Test
    void testAuthenticateWithK8s() {

        MockWebServer server = new MockWebServer();

        MockResponse response = new MockResponse()
                .addHeader("Content-Type", "application/json")
                .setBody(buildSuccessAuthResponse());
        server.enqueue(response);
        server.start();

        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(server.getPort())
                .token(null)
                .vaultRoleForK8sAuth("xxxxxxxxxx")
                .build();

        K8sTokenReader k8sTokenReaderMock = mock(K8sTokenReader.class);
        when(k8sTokenReaderMock.getKubernetesServiceAccountToken()).thenReturn("ey...");

        VaultSecretManagerConfigurator configurator = VaultSecretManagerConfigurator.builder()
                .withProperties(properties)
                .withK8sTokenReader(k8sTokenReaderMock)
                .build();

        VaultAuthenticator vaultAuthenticator = configurator.getVaultAuthenticator();

        StepVerifier.create(vaultAuthenticator.login())
                .expectSubscription()
                .expectNextMatches(authResponse -> {
                    assertEquals("hvs.dummytoken", authResponse.getClientToken());
                    return true;
                })
                .verifyComplete();

        assertEquals("/v1/auth/kubernetes/login", server.takeRequest().getPath());

        server.shutdown();
    }

    @Test
    void testLoginWrapsHttpErrorInSecretException() {
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(8200)
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxx")
                .build();

        IOException ioException = new IOException("Connection refused");
        HttpClient httpClient = mock(HttpClient.class);
        when(httpClient.sendAsync(Mockito.any(), Mockito.<HttpResponse.BodyHandler<String>>any()))
                .thenReturn(CompletableFuture.failedFuture(ioException));

        VaultAuthenticator vaultAuthenticator = new VaultAuthenticator(httpClient, properties, new K8sTokenReader());

        StepVerifier.create(vaultAuthenticator.login())
                .expectErrorMatches(err -> err instanceof SecretException
                        && "Connection refused".equals(err.getMessage())
                        && err.getCause() == ioException)
                .verify();
    }

    @SneakyThrows
    @Test
    void testHandleNoCredentials() {
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(2020)
                .token(null)
                .roleId(null)
                .secretId(null)
                .vaultRoleForK8sAuth(null)
                .build();

        VaultSecretManagerConfigurator configurator = VaultSecretManagerConfigurator.builder()
                .withProperties(properties)
                .build();

        VaultAuthenticator vaultAuthenticator = configurator.getVaultAuthenticator();

        StepVerifier.create(vaultAuthenticator.login())
                .expectSubscription()
                .expectErrorMatches(throwable -> {
                    assertEquals("Could not perform login with vault. " +
                            "Please check your configuration", throwable.getMessage());
                    return true;
                })
                .verify();
    }

    @SneakyThrows
    @Test
    void testHandleFailedAuth() {
        MockWebServer server = new MockWebServer();

        MockResponse response = new MockResponse()
                .addHeader("Content-Type", "application/json")
                .setResponseCode(400)
                .setBody("""
                        {
                          "errors": [
                            "invalid role or secret ID"
                          ]
                        }""");
        server.enqueue(response);
        server.start();


        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .token(null)
                .host("localhost")
                .port(server.getPort())
                .roleId("xxxx")
                .secretId("yyyy")
                .build();

        VaultSecretManagerConfigurator configurator = VaultSecretManagerConfigurator.builder()
                .withProperties(properties)
                .build();

        VaultAuthenticator vaultAuthenticator = configurator.getVaultAuthenticator();

        StepVerifier.create(vaultAuthenticator.login())
                .expectSubscription()
                .expectErrorMatches(throwable -> {
                    assertTrue(throwable.getMessage().contains("invalid role or secret ID"));
                    return true;
                })
                .verify();

        assertEquals("/v1/auth/approle/login", server.takeRequest().getPath());
        server.shutdown();
    }

    @Test
    @SuppressWarnings("unchecked")
    void testTokenIsNotReusedAfterItsLease() {
        // Logins that complete at once, so the cache sets the expiration before login() emits
        HttpResponse<String> first = mock(HttpResponse.class);
        when(first.statusCode()).thenReturn(200);
        when(first.body()).thenReturn(authBody("hvs.first", 10));
        HttpResponse<String> second = mock(HttpResponse.class);
        when(second.statusCode()).thenReturn(200);
        when(second.body()).thenReturn(authBody("hvs.second", 10));
        HttpClient httpClient = mock(HttpClient.class);
        when(httpClient.sendAsync(Mockito.any(), Mockito.<HttpResponse.BodyHandler<String>>any()))
                .thenReturn(CompletableFuture.completedFuture(first), CompletableFuture.completedFuture(second));
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxxx")
                .build();
        VaultAuthenticator vaultAuthenticator =
                new VaultAuthenticator(httpClient, properties, new K8sTokenReader(), now::get);

        assertEquals("hvs.first", vaultAuthenticator.login().block().getClientToken());
        // A 10 s lease is cached for 80% of it: 8 s
        now.addAndGet(Duration.ofSeconds(8).toNanos() - 1);
        assertEquals("hvs.first", vaultAuthenticator.login().block().getClientToken());
        now.incrementAndGet();
        assertEquals("hvs.second", vaultAuthenticator.login().block().getClientToken());
        Mockito.verify(httpClient, Mockito.times(2))
                .sendAsync(Mockito.any(), Mockito.<HttpResponse.BodyHandler<String>>any());
    }

    @SneakyThrows
    @Test
    void testInvalidTokenIsDiscardedAndReplacedOnNextLogin() {
        MockWebServer server = startAuthServer(authResponse("hvs.first", 600), lookupSelf(403),
                authResponse("hvs.second", 600), lookupSelf(403));
        try {
            VaultAuthenticator vaultAuthenticator = roleIdAuthenticator(server);
            AuthResponse first = vaultAuthenticator.login().block();
            now.addAndGet(RecentLogin.MIN_AGE_TO_DISCARD.toNanos());

            assertEquals(Boolean.TRUE, vaultAuthenticator.discardIfInvalid(first).block());
            server.takeRequest();
            RecordedRequest lookup = server.takeRequest();
            assertEquals("/v1/auth/token/lookup-self", lookup.getPath());
            assertEquals("hvs.first", lookup.getHeader("X-Vault-Token"));
            assertEquals("hvs.second", vaultAuthenticator.login().block().getClientToken());
            // Discarding the old token again keeps the new one
            assertEquals(Boolean.TRUE, vaultAuthenticator.discardIfInvalid(first).block());
            assertEquals("hvs.second", vaultAuthenticator.login().block().getClientToken());
            assertEquals(4, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testValidTokenIsKeptWhenVaultDeniesThePath() {
        MockWebServer server = startAuthServer(authResponse("hvs.first", 600), lookupSelf(200));
        try {
            VaultAuthenticator vaultAuthenticator = roleIdAuthenticator(server);
            AuthResponse first = vaultAuthenticator.login().block();
            now.addAndGet(RecentLogin.MIN_AGE_TO_DISCARD.toNanos());

            assertNotEquals(Boolean.TRUE, vaultAuthenticator.discardIfInvalid(first).block());
            assertEquals("hvs.first", vaultAuthenticator.login().block().getClientToken());
            assertEquals(2, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testTokenIsKeptWhenVaultCannotTellIfItIsValid() {
        MockWebServer server = startAuthServer(authResponse("hvs.first", 600), lookupSelf(500));
        try {
            VaultAuthenticator vaultAuthenticator = roleIdAuthenticator(server);
            AuthResponse first = vaultAuthenticator.login().block();
            now.addAndGet(RecentLogin.MIN_AGE_TO_DISCARD.toNanos());

            assertNotEquals(Boolean.TRUE, vaultAuthenticator.discardIfInvalid(first).block());
            assertEquals("hvs.first", vaultAuthenticator.login().block().getClientToken());
            assertEquals(2, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testRecentTokenIsKeptWithoutAskingVault() {
        MockWebServer server = startAuthServer(authResponse("hvs.first", 600));
        try {
            VaultAuthenticator vaultAuthenticator = roleIdAuthenticator(server);
            AuthResponse first = vaultAuthenticator.login().block();

            // A 403 on a token Vault has just issued is a denied path, so Vault is not asked about the token
            now.addAndGet(RecentLogin.MIN_AGE_TO_DISCARD.toNanos() - 1);
            assertEquals(Boolean.FALSE, vaultAuthenticator.discardIfInvalid(first).block());
            assertEquals("hvs.first", vaultAuthenticator.login().block().getClientToken());
            assertEquals(1, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void testCancellingALoginDoesNotCancelItForOtherCallers() {
        CompletableFuture<HttpResponse<String>> pending = new CompletableFuture<>();
        HttpClient httpClient = mock(HttpClient.class);
        when(httpClient.sendAsync(Mockito.any(), Mockito.<HttpResponse.BodyHandler<String>>any())).thenReturn(pending);
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxxx")
                .build();
        VaultAuthenticator vaultAuthenticator =
                new VaultAuthenticator(httpClient, properties, new K8sTokenReader(), now::get);

        // A caller that gives up (as the connector does after a 403) must not cancel the login other callers share
        StepVerifier.create(vaultAuthenticator.login().timeout(Duration.ofMillis(50)))
                .expectError(TimeoutException.class)
                .verify();
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(200);
        when(response.body()).thenReturn(authBody("hvs.first", 600));
        pending.complete(response);

        assertEquals("hvs.first", vaultAuthenticator.login().block().getClientToken());
        Mockito.verify(httpClient, Mockito.times(1))
                .sendAsync(Mockito.any(), Mockito.<HttpResponse.BodyHandler<String>>any());
    }

    @SneakyThrows
    @Test
    void testConfiguredTokenIsNotDiscarded() {
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .token("hvs.configured")
                .build();
        VaultAuthenticator vaultAuthenticator = VaultSecretManagerConfigurator.builder()
                .withProperties(properties)
                .build()
                .getVaultAuthenticator();

        assertNotEquals(
                Boolean.TRUE,
                vaultAuthenticator.discardIfInvalid(AuthResponse.builder().clientToken("hvs.configured").build())
                        .block()
        );
    }

    @SneakyThrows
    private MockWebServer startAuthServer(MockResponse... responses) {
        MockWebServer server = new MockWebServer();
        for (MockResponse response : responses) {
            server.enqueue(response);
        }
        server.start();
        return server;
    }

    @SneakyThrows
    private VaultAuthenticator roleIdAuthenticator(MockWebServer server) {
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(server.getPort())
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxxx")
                .build();
        return new VaultAuthenticator(HttpClient.newHttpClient(), properties, new K8sTokenReader(), now::get);
    }

    private MockResponse authResponse(String token, long leaseSeconds) {
        return new MockResponse()
                .addHeader("Content-Type", "application/json")
                .setBody(authBody(token, leaseSeconds));
    }

    private String authBody(String token, long leaseSeconds) {
        return buildSuccessAuthResponse()
                .replace("hvs.dummytoken", token)
                .replace("\"lease_duration\": 600", "\"lease_duration\": " + leaseSeconds);
    }

    private MockResponse lookupSelf(int status) {
        return new MockResponse().setResponseCode(status).setBody("{}");
    }

    private String buildSuccessAuthResponse() {
        return """
                {
                    "request_id": "260fa017-e8e1-e3b5-a194-5ebe86e53275",
                    "lease_id": "",
                    "renewable": false,
                    "lease_duration": 0,
                    "data": null,
                    "wrap_info": null,
                    "warnings": null,
                    "auth": {
                        "client_token": "hvs.dummytoken",
                        "accessor": "accessor.dummy",
                        "policies": [
                            "default"
                        ],
                        "token_policies": [
                            "default"
                        ],
                        "metadata": {
                            "role_name": "my-role"
                        },
                        "lease_duration": 600,
                        "renewable": true,
                        "entity_id": "656855e4-82b7-b874-6da7-ce2dff19711e",
                        "token_type": "service",
                        "orphan": true,
                        "mfa_requirement": null,
                        "num_uses": 0
                    }
                }""";
    }
}
