package co.com.bancolombia.secretsmanager.vaultsync.connector;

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
import org.mockito.junit.jupiter.MockitoExtension;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class VaultAuthenticatorTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    /** Drives the token cache expiration and the age of the last login. */
    private final AtomicLong now = new AtomicLong();

    private static final int CONCURRENT_CALLS = 20;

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

        AuthResponse authResponse = vaultAuthenticator.login();
        assertNotNull(authResponse);
        assertEquals("hvs.dummytoken", authResponse.getClientToken());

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

        AuthResponse authResponse = vaultAuthenticator.login();
        assertNotNull(authResponse);
        assertEquals("hvs.dummytoken", authResponse.getClientToken());

        assertEquals("/v1/auth/kubernetes/login", server.takeRequest().getPath());

        server.shutdown();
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

        SecretException exception = assertThrows(SecretException.class, vaultAuthenticator::login);
        assertEquals("Could not perform login with vault. Please check your configuration", exception.getMessage());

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

        SecretException exception = assertThrows(SecretException.class, vaultAuthenticator::login);
        assertTrue(exception.getMessage().contains("invalid role or secret ID"));

        assertEquals("/v1/auth/approle/login", server.takeRequest().getPath());
        server.shutdown();
    }

    @SneakyThrows
    @Test
    void testConcurrentRoleIdLoginsCallVaultOnce() {
        MockWebServer server = startDelayedAuthServer();
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(server.getPort())
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxxx")
                .build();
        VaultAuthenticator vaultAuthenticator = VaultSecretManagerConfigurator.builder()
                .withProperties(properties)
                .build()
                .getVaultAuthenticator();

        assertSingleLogin(server, vaultAuthenticator);
    }

    @SneakyThrows
    @Test
    void testConcurrentK8sLoginsCallVaultOnce() {
        MockWebServer server = startDelayedAuthServer();
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(server.getPort())
                .token(null)
                .vaultRoleForK8sAuth("xxxxxxxxxx")
                .build();
        K8sTokenReader k8sTokenReaderMock = mock(K8sTokenReader.class);
        when(k8sTokenReaderMock.getKubernetesServiceAccountToken()).thenReturn("ey...");
        VaultAuthenticator vaultAuthenticator = VaultSecretManagerConfigurator.builder()
                .withProperties(properties)
                .withK8sTokenReader(k8sTokenReaderMock)
                .build()
                .getVaultAuthenticator();

        assertSingleLogin(server, vaultAuthenticator);
    }

    @SneakyThrows
    @Test
    void testTokenIsNotReusedAfterItsLease() {
        MockWebServer server = startAuthServer(authResponse("hvs.first", 10), authResponse("hvs.second", 10));
        try {
            VaultAuthenticator vaultAuthenticator = roleIdAuthenticator(server);

            assertEquals("hvs.first", vaultAuthenticator.login().getClientToken());
            // A 10 s lease is cached for 80% of it: 8 s
            now.addAndGet(Duration.ofSeconds(8).toNanos() - 1);
            assertEquals("hvs.first", vaultAuthenticator.login().getClientToken());
            now.incrementAndGet();
            assertEquals("hvs.second", vaultAuthenticator.login().getClientToken());
            assertEquals(2, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testInvalidTokenIsDiscardedAndReplacedOnNextLogin() {
        MockWebServer server = startAuthServer(authResponse("hvs.first", 600), lookupSelf(403),
                authResponse("hvs.second", 600), lookupSelf(403));
        try {
            VaultAuthenticator vaultAuthenticator = roleIdAuthenticator(server);
            AuthResponse first = vaultAuthenticator.login();
            now.addAndGet(RecentLogin.MIN_AGE_TO_DISCARD.toNanos());

            assertTrue(vaultAuthenticator.discardIfInvalid(first, TIMEOUT));
            server.takeRequest();
            RecordedRequest lookup = server.takeRequest();
            assertEquals("/v1/auth/token/lookup-self", lookup.getPath());
            assertEquals("hvs.first", lookup.getHeader("X-Vault-Token"));
            assertEquals("hvs.second", vaultAuthenticator.login().getClientToken());
            // Discarding the old token again keeps the new one
            assertTrue(vaultAuthenticator.discardIfInvalid(first, TIMEOUT));
            assertEquals("hvs.second", vaultAuthenticator.login().getClientToken());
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
            AuthResponse first = vaultAuthenticator.login();
            now.addAndGet(RecentLogin.MIN_AGE_TO_DISCARD.toNanos());

            assertFalse(vaultAuthenticator.discardIfInvalid(first, TIMEOUT));
            assertEquals("hvs.first", vaultAuthenticator.login().getClientToken());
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
            AuthResponse first = vaultAuthenticator.login();
            now.addAndGet(RecentLogin.MIN_AGE_TO_DISCARD.toNanos());

            assertFalse(vaultAuthenticator.discardIfInvalid(first, TIMEOUT));
            assertEquals("hvs.first", vaultAuthenticator.login().getClientToken());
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
            AuthResponse first = vaultAuthenticator.login();

            // A 403 on a token Vault has just issued is a denied path, so Vault is not asked about the token
            now.addAndGet(RecentLogin.MIN_AGE_TO_DISCARD.toNanos() - 1);
            assertFalse(vaultAuthenticator.discardIfInvalid(first, TIMEOUT));
            assertEquals("hvs.first", vaultAuthenticator.login().getClientToken());
            assertEquals(1, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testInterruptionWhileAskingVaultIsReported() {
        MockWebServer server = startAuthServer(authResponse("hvs.first", 600), lookupSelf(403));
        try {
            VaultAuthenticator vaultAuthenticator = roleIdAuthenticator(server);
            AuthResponse first = vaultAuthenticator.login();
            now.addAndGet(RecentLogin.MIN_AGE_TO_DISCARD.toNanos());

            Thread.currentThread().interrupt();
            SecretException ex = assertThrows(SecretException.class,
                    () -> vaultAuthenticator.discardIfInvalid(first, TIMEOUT));
            assertTrue(Thread.interrupted());
            assertInstanceOf(InterruptedException.class, ex.getCause());
            assertEquals("hvs.first", vaultAuthenticator.login().getClientToken());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    @SuppressWarnings("unchecked")
    void testTokenIsKeptWhenTheLookupFailsUnexpectedly() {
        HttpResponse<Object> loginResponse = mock(HttpResponse.class);
        when(loginResponse.statusCode()).thenReturn(200);
        when(loginResponse.body()).thenReturn(buildSuccessAuthResponse());
        HttpClient httpClient = mock(HttpClient.class);
        when(httpClient.send(any(), any())).thenAnswer(invocation -> {
            HttpRequest request = invocation.getArgument(0);
            if (request.uri().getPath().endsWith("/auth/token/lookup-self")) {
                throw new IllegalStateException("unexpected client failure");
            }
            return loginResponse;
        });
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxxx")
                .build();
        VaultAuthenticator vaultAuthenticator =
                new VaultAuthenticator(httpClient, properties, new K8sTokenReader(), now::get);
        AuthResponse first = vaultAuthenticator.login();
        now.addAndGet(RecentLogin.MIN_AGE_TO_DISCARD.toNanos());

        assertFalse(vaultAuthenticator.discardIfInvalid(first, TIMEOUT));
        assertEquals(first.getClientToken(), vaultAuthenticator.login().getClientToken());
    }

    @SneakyThrows
    @Test
    void testLookupUsesTheGivenTimeout() {
        MockWebServer server = startAuthServer(authResponse("hvs.first", 600),
                lookupSelf(403).setHeadersDelay(500, TimeUnit.MILLISECONDS));
        try {
            VaultAuthenticator vaultAuthenticator = roleIdAuthenticator(server);
            AuthResponse first = vaultAuthenticator.login();
            now.addAndGet(RecentLogin.MIN_AGE_TO_DISCARD.toNanos());

            // No answer in time: the token is kept and the caller reports the original 403
            assertFalse(vaultAuthenticator.discardIfInvalid(first, Duration.ofMillis(50)));
            assertEquals("hvs.first", vaultAuthenticator.login().getClientToken());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testLoginUsesTheGivenTimeout() {
        MockWebServer server = startAuthServer(authResponse("hvs.first", 600)
                .setHeadersDelay(500, TimeUnit.MILLISECONDS));
        try {
            VaultAuthenticator vaultAuthenticator = roleIdAuthenticator(server);

            SecretException ex = assertThrows(SecretException.class,
                    () -> vaultAuthenticator.login(Duration.ofMillis(50)));
            assertInstanceOf(HttpTimeoutException.class, ex.getCause());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testLoginWaitsForAnotherCallersLoginAtMostTheGivenTimeout() {
        MockWebServer server = startAuthServer(authResponse("hvs.first", 600)
                .setHeadersDelay(500, TimeUnit.MILLISECONDS));
        try {
            VaultAuthenticator vaultAuthenticator = roleIdAuthenticator(server);
            CompletableFuture<AuthResponse> first = CompletableFuture.supplyAsync(() -> {
                try {
                    return vaultAuthenticator.login();
                } catch (SecretException e) {
                    throw new IllegalStateException(e);
                }
            });
            // The first login is waiting for Vault
            assertNotNull(server.takeRequest(5, TimeUnit.SECONDS));

            SecretException ex = assertThrows(SecretException.class,
                    () -> vaultAuthenticator.login(Duration.ofMillis(50)));
            assertInstanceOf(TimeoutException.class, ex.getCause());
            assertEquals("hvs.first", first.get(5, TimeUnit.SECONDS).getClientToken());
            assertEquals(1, server.getRequestCount());
        } finally {
            server.shutdown();
        }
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

        AuthResponse configured = AuthResponse.builder().clientToken("hvs.configured").build();
        assertFalse(vaultAuthenticator.discardIfInvalid(configured, TIMEOUT));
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
                .setBody(buildSuccessAuthResponse()
                        .replace("hvs.dummytoken", token)
                        .replace("\"lease_duration\": 600", "\"lease_duration\": " + leaseSeconds));
    }

    private MockResponse lookupSelf(int status) {
        return new MockResponse().setResponseCode(status).setBody("{}");
    }

    @SneakyThrows
    private MockWebServer startDelayedAuthServer() {
        MockWebServer server = new MockWebServer();
        for (int i = 0; i < CONCURRENT_CALLS; i++) {
            server.enqueue(new MockResponse()
                    .addHeader("Content-Type", "application/json")
                    .setBody(buildSuccessAuthResponse())
                    .setBodyDelay(200, TimeUnit.MILLISECONDS));
        }
        server.start();
        return server;
    }

    @SneakyThrows
    private void assertSingleLogin(MockWebServer server, VaultAuthenticator vaultAuthenticator) {
        try {
            List<AuthResponse> responses = ConcurrentCalls.run(CONCURRENT_CALLS, vaultAuthenticator::login);

            assertEquals(1, server.getRequestCount());
            responses.forEach(response -> assertEquals("hvs.dummytoken", response.getClientToken()));
        } finally {
            server.shutdown();
        }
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
