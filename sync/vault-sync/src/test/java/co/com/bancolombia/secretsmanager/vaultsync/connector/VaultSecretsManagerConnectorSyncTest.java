package co.com.bancolombia.secretsmanager.vaultsync.connector;

import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.vault.auth.AuthResponse;
import co.com.bancolombia.secretsmanager.vault.config.VaultSecretsManagerProperties;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.SneakyThrows;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class VaultSecretsManagerConnectorSyncTest {

    @Mock
    VaultAuthenticator authenticator;

    /** Measures the retry budget. */
    private final AtomicLong now = new AtomicLong();

    @SneakyThrows
    @Test
    void testGetSecretContent() {

        MockWebServer server = new MockWebServer();

        MockResponse response = new MockResponse()
                .addHeader("Content-Type", "application/json")
                .setResponseCode(200)
                .setBody(secretPayload());
        server.enqueue(response);
        server.start();

        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(server.getPort())
                .ssl(false)
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxx")
                .build();

        VaultSecretManagerConfigurator configurator = VaultSecretManagerConfigurator.builder()
                .withProperties(properties)
                .build();

        HttpClient httpClient = configurator.getHttpClient();

        when(authenticator.login()).thenReturn(AuthResponse.builder().clientToken("hvs.dummy").build());

        VaultSecretsManagerConnectorSync vaultSecretsManagerConnectorSync =
                new VaultSecretsManagerConnectorSync(httpClient, authenticator, properties);

        String secret = vaultSecretsManagerConnectorSync.getSecret("/path1/foo/bar");
        assertNotNull(secret);
        assertTrue(secret.contains("password")
                && secret.contains("secret")
                && secret.contains("port")
                && secret.contains("1234")
                && secret.contains("host")
                && secret.contains("localhost")
                && secret.contains("user")
                && secret.contains("jhon"));

        assertEquals("/v1/kv/data//path1/foo/bar", server.takeRequest().getPath());

        server.shutdown();
    }

    @SneakyThrows
    @Test
    void testLoginErrorIsPropagatedWithoutRequestingSecret() {

        MockWebServer server = new MockWebServer();
        server.start();
        try {
            VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                    .host("localhost")
                    .port(server.getPort())
                    .ssl(false)
                    .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                    .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxx")
                    .build();

            VaultSecretManagerConfigurator configurator = VaultSecretManagerConfigurator.builder()
                    .withProperties(properties)
                    .build();

            HttpClient httpClient = configurator.getHttpClient();

            SecretException loginError = new SecretException("Error performing operation with vault: approle down");
            when(authenticator.login()).thenThrow(loginError);

            VaultSecretsManagerConnectorSync vaultSecretsManagerConnectorSync =
                    new VaultSecretsManagerConnectorSync(httpClient, authenticator, properties);

            SecretException ex = assertThrows(SecretException.class,
                    () -> vaultSecretsManagerConnectorSync.getSecret("/path1/foo/bar"));

            // the real login error reaches the caller and no request is sent to Vault with an empty token
            assertSame(loginError, ex);
            assertEquals(0, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testHandleNonSuccessfulSecretResponse() {
        MockWebServer server = new MockWebServer();
        server.enqueue(new MockResponse()
                .addHeader("Content-Type", "application/json")
                .setResponseCode(403)
                .setBody("{\"errors\":[\"permission denied\"]}"));
        server.start();
        try {
            VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                    .host("localhost")
                    .port(server.getPort())
                    .ssl(false)
                    .build();

            HttpClient httpClient = VaultSecretManagerConfigurator.builder()
                    .withProperties(properties)
                    .build()
                    .getHttpClient();

            when(authenticator.login()).thenReturn(AuthResponse.builder().clientToken("hvs.dummy").build());

            VaultSecretsManagerConnectorSync vaultSecretsManagerConnectorSync =
                    new VaultSecretsManagerConnectorSync(httpClient, authenticator, properties);

            SecretException ex = assertThrows(SecretException.class,
                    () -> vaultSecretsManagerConnectorSync.getSecret("/path1/foo/bar"));

            assertEquals("{\"errors\":[\"permission denied\"]}", ex.getMessage());
            assertEquals("hvs.dummy", server.takeRequest().getHeader("X-Vault-Token"));
            // A token that cannot be discarded is not retried
            assertEquals(1, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testHandleIOException() {

        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(8200)
                .ssl(false)
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxx")
                .build();

        HttpClient httpClient = Mockito.mock(HttpClient.class);
        IOException ioException = new IOException("Dummy IO Exception");
        when(httpClient.send(Mockito.any(), Mockito.any())).thenThrow(ioException);
        when(authenticator.login()).thenReturn(AuthResponse.builder().clientToken("hvs.dummy").build());

        VaultSecretsManagerConnectorSync vaultSecretsManagerConnectorSync =
                new VaultSecretsManagerConnectorSync(httpClient, authenticator, properties);

        SecretException ex = assertThrows(SecretException.class,
                () -> vaultSecretsManagerConnectorSync.getSecret("/path1/foo/bar"));
        assertSame(ioException, ex.getCause());

    }

    @SneakyThrows
    @Test
    void testHandleInterruptedException() {

        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(8200)
                .ssl(false)
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxx")
                .build();

        HttpClient httpClient = Mockito.mock(HttpClient.class);
        when(httpClient.send(Mockito.any(), Mockito.any())).thenThrow(new InterruptedException("Dummy Interrupted Exception"));
        when(authenticator.login()).thenReturn(AuthResponse.builder().clientToken("hvs.dummy").build());

        VaultSecretsManagerConnectorSync vaultSecretsManagerConnectorSync =
                new VaultSecretsManagerConnectorSync(httpClient, authenticator, properties);

        assertThrows(SecretException.class,
                () -> vaultSecretsManagerConnectorSync.getSecret("/path1/foo/bar"));

    }

    @SneakyThrows
    @Test
    void testGetSecretContentNoAuthUseTokenProvided() {

        MockWebServer server = new MockWebServer();

        MockResponse response = new MockResponse()
                .addHeader("Content-Type", "application/json")
                .setResponseCode(200)
                .setBody(secretPayload());
        server.enqueue(response);
        server.start();

        VaultSecretManagerConfigurator configurator = VaultSecretManagerConfigurator.builder()
                .withProperties(VaultSecretsManagerProperties.builder()
                        .host("localhost")
                        .port(server.getPort())
                        .ssl(false)
                        .token("shv.xxxxxxxxxx")
                        .build())
                .build();

        VaultSecretsManagerConnectorSync vaultSecretsManagerConnectorSync =
                configurator.getVaultClient();

        String secret = vaultSecretsManagerConnectorSync.getSecret("/path1/foo/bar");
        assertNotNull(secret);
        assertTrue(secret.contains("password")
                && secret.contains("secret")
                && secret.contains("port")
                && secret.contains("1234")
                && secret.contains("host")
                && secret.contains("localhost")
                && secret.contains("user")
                && secret.contains("jhon"));

        assertEquals("/v1/kv/data//path1/foo/bar", server.takeRequest().getPath());

        server.shutdown();
    }

    @SneakyThrows
    @Test
    void testGetSecretPojo() {

        MockWebServer server = new MockWebServer();

        MockResponse response = new MockResponse()
                .addHeader("Content-Type", "application/json")
                .setResponseCode(200)
                .setBody(secretPayload());
        server.enqueue(response);
        server.start();

        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(server.getPort())
                .ssl(false)
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxx")
                .build();

        VaultSecretManagerConfigurator configurator = VaultSecretManagerConfigurator.builder()
                .withProperties(properties)
                .build();

        HttpClient httpClient = configurator.getHttpClient();

        when(authenticator.login()).thenReturn(AuthResponse.builder().clientToken("hvs.dummy").build());

        VaultSecretsManagerConnectorSync vaultSecretsManagerConnectorSync =
                new VaultSecretsManagerConnectorSync(httpClient, authenticator, properties);

        SamplePojo pojo = vaultSecretsManagerConnectorSync.getSecret("/path1/foo/bar", SamplePojo.class);
        assertNotNull(pojo);
        assertTrue(pojo.getUser().equals("jhon")
                && pojo.getHost().equals("localhost")
                && pojo.getPort().equals("1234")
                && pojo.getPassword().equals("secret"));

        assertEquals("/v1/kv/data//path1/foo/bar", server.takeRequest().getPath());

        server.shutdown();
    }

    @SneakyThrows
    @Test
    void testConcurrentReadsOfSameSecretHitVaultOnce() {
        int threads = 20;
        MockWebServer server = new MockWebServer();
        for (int i = 0; i < threads; i++) {
            server.enqueue(new MockResponse()
                    .addHeader("Content-Type", "application/json")
                    .setBody(secretPayload())
                    .setBodyDelay(200, TimeUnit.MILLISECONDS));
        }
        server.start();
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(server.getPort())
                .ssl(false)
                .token("hvs.dummy")
                .build();
        HttpClient httpClient = VaultSecretManagerConfigurator.builder()
                .withProperties(properties)
                .build()
                .getHttpClient();
        when(authenticator.login()).thenReturn(AuthResponse.builder().clientToken("hvs.dummy").build());
        VaultSecretsManagerConnectorSync connector =
                new VaultSecretsManagerConnectorSync(httpClient, authenticator, properties);

        try {
            List<String> secrets = ConcurrentCalls.run(threads, () -> connector.getSecret("/path1/foo/bar"));

            assertEquals(1, server.getRequestCount());
            assertTrue(secrets.stream().allMatch(secret -> secret.contains("jhon")));
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testConcurrentReadsShareOneFailedVaultCall() {
        int threads = 20;
        MockWebServer server = new MockWebServer();
        for (int i = 0; i < threads; i++) {
            server.enqueue(new MockResponse()
                    .setResponseCode(500)
                    .setBody("{\"errors\":[\"boom\"]}")
                    .setBodyDelay(1, TimeUnit.SECONDS));
        }
        server.start();
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(server.getPort())
                .ssl(false)
                .token("hvs.dummy")
                .build();
        HttpClient httpClient = VaultSecretManagerConfigurator.builder()
                .withProperties(properties)
                .build()
                .getHttpClient();
        when(authenticator.login()).thenReturn(AuthResponse.builder().clientToken("hvs.dummy").build());
        VaultSecretsManagerConnectorSync connector =
                new VaultSecretsManagerConnectorSync(httpClient, authenticator, properties);

        try {
            List<Boolean> failed = ConcurrentCalls.run(threads, () -> {
                try {
                    connector.getSecret("/path1/foo/bar");
                    return false;
                } catch (SecretException e) {
                    return true;
                }
            });

            assertEquals(1, server.getRequestCount());
            assertTrue(failed.stream().allMatch(Boolean::booleanValue));
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testFailedReadIsNotCached() {
        MockWebServer server = new MockWebServer();
        server.enqueue(new MockResponse().setResponseCode(500).setBody("{\"errors\":[\"boom\"]}"));
        server.enqueue(new MockResponse()
                .addHeader("Content-Type", "application/json")
                .setBody(secretPayload()));
        server.start();
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(server.getPort())
                .ssl(false)
                .token("hvs.dummy")
                .build();
        HttpClient httpClient = VaultSecretManagerConfigurator.builder()
                .withProperties(properties)
                .build()
                .getHttpClient();
        when(authenticator.login()).thenReturn(AuthResponse.builder().clientToken("hvs.dummy").build());
        VaultSecretsManagerConnectorSync connector =
                new VaultSecretsManagerConnectorSync(httpClient, authenticator, properties);

        try {
            assertThrows(SecretException.class, () -> connector.getSecret("/path1/foo/bar"));
            assertTrue(connector.getSecret("/path1/foo/bar").contains("jhon"));
            assertEquals(2, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testRejectedTokenIsReplacedAndReadRetried() {
        MockWebServer server = new MockWebServer();
        server.enqueue(new MockResponse().setResponseCode(403).setBody("{\"errors\":[\"permission denied\"]}"));
        server.enqueue(new MockResponse()
                .addHeader("Content-Type", "application/json")
                .setBody(secretPayload()));
        server.start();
        AuthResponse first = AuthResponse.builder().clientToken("hvs.first").build();
        when(authenticator.login()).thenReturn(first);
        when(authenticator.login(VaultSecretsManagerConnectorSync.RETRY_BUDGET))
                .thenReturn(AuthResponse.builder().clientToken("hvs.second").build());
        when(authenticator.discardIfInvalid(first, VaultSecretsManagerConnectorSync.RETRY_BUDGET)).thenReturn(true);
        VaultSecretsManagerConnectorSync connector = connectorWithRoleId(server);

        try {
            assertTrue(connector.getSecret("/path1/foo/bar").contains("jhon"));
            assertEquals("hvs.first", server.takeRequest().getHeader("X-Vault-Token"));
            assertEquals("hvs.second", server.takeRequest().getHeader("X-Vault-Token"));
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testReadIsRetriedOnlyOnce() {
        MockWebServer server = new MockWebServer();
        server.enqueue(new MockResponse().setResponseCode(403).setBody("{\"errors\":[\"permission denied\"]}"));
        server.enqueue(new MockResponse().setResponseCode(403).setBody("{\"errors\":[\"still denied\"]}"));
        server.start();
        when(authenticator.login()).thenReturn(AuthResponse.builder().clientToken("hvs.first").build());
        when(authenticator.login(any(Duration.class)))
                .thenReturn(AuthResponse.builder().clientToken("hvs.second").build());
        when(authenticator.discardIfInvalid(any(), any())).thenReturn(true);
        VaultSecretsManagerConnectorSync connector = connectorWithRoleId(server);

        try {
            SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("/path1/foo/bar"));
            assertEquals("{\"errors\":[\"still denied\"]}", ex.getMessage());
            assertEquals(2, server.getRequestCount());
            verify(authenticator, times(1)).discardIfInvalid(any(), any());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testRetryRequestsShareTheBudget() {
        MockWebServer server = new MockWebServer();
        server.enqueue(new MockResponse().setResponseCode(403).setBody("{\"errors\":[\"permission denied\"]}"));
        server.enqueue(new MockResponse()
                .addHeader("Content-Type", "application/json")
                .setBody(secretPayload()));
        server.start();
        AuthResponse first = AuthResponse.builder().clientToken("hvs.first").build();
        when(authenticator.login()).thenReturn(first);
        when(authenticator.discardIfInvalid(first, VaultSecretsManagerConnectorSync.RETRY_BUDGET)).thenAnswer(i -> {
            now.addAndGet(Duration.ofSeconds(2).toNanos());
            return true;
        });
        // The login may take what the lookup left of the budget
        when(authenticator.login(Duration.ofSeconds(3)))
                .thenReturn(AuthResponse.builder().clientToken("hvs.second").build());
        VaultSecretsManagerConnectorSync connector = connectorWithRoleId(server);

        try {
            assertTrue(connector.getSecret("/path1/foo/bar").contains("jhon"));
            assertEquals(2, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testForbiddenIsReportedWhenTheLookupUsesTheBudget() {
        MockWebServer server = new MockWebServer();
        server.enqueue(new MockResponse().setResponseCode(403).setBody("{\"errors\":[\"permission denied\"]}"));
        server.start();
        AuthResponse first = AuthResponse.builder().clientToken("hvs.first").build();
        when(authenticator.login()).thenReturn(first);
        when(authenticator.discardIfInvalid(first, VaultSecretsManagerConnectorSync.RETRY_BUDGET)).thenAnswer(i -> {
            now.addAndGet(VaultSecretsManagerConnectorSync.RETRY_BUDGET.toNanos());
            return true;
        });
        VaultSecretsManagerConnectorSync connector = connectorWithRoleId(server);

        try {
            SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("/path1/foo/bar"));
            assertEquals("{\"errors\":[\"permission denied\"]}", ex.getMessage());
            verify(authenticator, never()).login(any(Duration.class));
            assertEquals(1, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testForbiddenIsReportedWhenTheLoginUsesTheBudget() {
        MockWebServer server = new MockWebServer();
        server.enqueue(new MockResponse().setResponseCode(403).setBody("{\"errors\":[\"permission denied\"]}"));
        server.start();
        AuthResponse first = AuthResponse.builder().clientToken("hvs.first").build();
        when(authenticator.login()).thenReturn(first);
        when(authenticator.discardIfInvalid(first, VaultSecretsManagerConnectorSync.RETRY_BUDGET)).thenReturn(true);
        when(authenticator.login(VaultSecretsManagerConnectorSync.RETRY_BUDGET)).thenAnswer(i -> {
            now.addAndGet(VaultSecretsManagerConnectorSync.RETRY_BUDGET.toNanos());
            return AuthResponse.builder().clientToken("hvs.second").build();
        });
        VaultSecretsManagerConnectorSync connector = connectorWithRoleId(server);

        try {
            SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("/path1/foo/bar"));
            assertEquals("{\"errors\":[\"permission denied\"]}", ex.getMessage());
            assertEquals(1, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testForbiddenIsReportedWhenTheLoginTimesOut() {
        MockWebServer server = new MockWebServer();
        server.enqueue(new MockResponse().setResponseCode(403).setBody("{\"errors\":[\"permission denied\"]}"));
        server.start();
        AuthResponse first = AuthResponse.builder().clientToken("hvs.first").build();
        when(authenticator.login()).thenReturn(first);
        when(authenticator.discardIfInvalid(first, VaultSecretsManagerConnectorSync.RETRY_BUDGET)).thenReturn(true);
        when(authenticator.login(VaultSecretsManagerConnectorSync.RETRY_BUDGET)).thenThrow(
                new SecretException("Error performing operation with vault: request timed out",
                        new HttpTimeoutException("request timed out")));
        VaultSecretsManagerConnectorSync connector = connectorWithRoleId(server);

        try {
            SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("/path1/foo/bar"));
            assertEquals("{\"errors\":[\"permission denied\"]}", ex.getMessage());
            assertEquals(1, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    @Test
    void testForbiddenIsReportedWhenTheRepeatedReadTimesOut() {
        MockWebServer server = new MockWebServer();
        server.enqueue(new MockResponse().setResponseCode(403).setBody("{\"errors\":[\"permission denied\"]}"));
        server.enqueue(new MockResponse()
                .addHeader("Content-Type", "application/json")
                .setBody(secretPayload())
                .setHeadersDelay(500, TimeUnit.MILLISECONDS));
        server.start();
        AuthResponse first = AuthResponse.builder().clientToken("hvs.first").build();
        when(authenticator.login()).thenReturn(first);
        when(authenticator.discardIfInvalid(first, VaultSecretsManagerConnectorSync.RETRY_BUDGET)).thenReturn(true);
        // The new login leaves 50 ms of the budget for the repeated read
        when(authenticator.login(VaultSecretsManagerConnectorSync.RETRY_BUDGET)).thenAnswer(i -> {
            now.addAndGet(VaultSecretsManagerConnectorSync.RETRY_BUDGET.minusMillis(50).toNanos());
            return AuthResponse.builder().clientToken("hvs.second").build();
        });
        VaultSecretsManagerConnectorSync connector = connectorWithRoleId(server);

        try {
            SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("/path1/foo/bar"));
            assertEquals("{\"errors\":[\"permission denied\"]}", ex.getMessage());
            assertEquals(2, server.getRequestCount());
        } finally {
            server.shutdown();
        }
    }

    @SneakyThrows
    private VaultSecretsManagerConnectorSync connectorWithRoleId(MockWebServer server) {
        VaultSecretsManagerProperties properties = VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(server.getPort())
                .ssl(false)
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxx")
                .build();
        HttpClient httpClient = VaultSecretManagerConfigurator.builder()
                .withProperties(properties)
                .build()
                .getHttpClient();
        return new VaultSecretsManagerConnectorSync(httpClient, authenticator, properties, now::get);
    }

    private String secretPayload() {
        return """
                {
                  "request_id": "0bdf4c9c-1d24-bbc8-e281-1a09197a87d2",
                  "lease_id": "",
                  "renewable": false,
                  "lease_duration": 0,
                  "data": {
                    "data": {
                      "host": "localhost",
                      "password": "secret",
                      "port": "1234",
                      "user": "jhon"
                    },
                    "metadata": {
                      "created_time": "2023-12-22T03:04:59.26619441Z",
                      "custom_metadata": null,
                      "deletion_time": "",
                      "destroyed": false,
                      "version": 1
                    }
                  },
                  "wrap_info": null,
                  "warnings": null,
                  "auth": null
                }""";
    }

    @Getter
    @AllArgsConstructor
    @NoArgsConstructor
    private static class SamplePojo {
        private String password;
        private String host;
        private String user;
        private String port;
    }
}
