package co.com.bancolombia.secretsmanager.vaultsync.connector;

import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.vault.K8sTokenReader;
import co.com.bancolombia.secretsmanager.vault.auth.AuthResponse;
import co.com.bancolombia.secretsmanager.vault.config.VaultSecretsManagerProperties;
import lombok.SneakyThrows;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class VaultAuthenticatorTest {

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
