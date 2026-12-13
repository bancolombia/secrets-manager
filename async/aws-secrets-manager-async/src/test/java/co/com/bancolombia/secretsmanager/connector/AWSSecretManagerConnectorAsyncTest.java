package co.com.bancolombia.secretsmanager.connector;

import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.config.AWSSecretsManagerConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.Disposable;
import reactor.test.StepVerifier;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerAsyncClient;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerAsyncClientBuilder;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse;
import software.amazon.awssdk.services.secretsmanager.model.InvalidParameterException;
import software.amazon.awssdk.services.secretsmanager.model.ResourceNotFoundException;

import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeoutException;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AWSSecretManagerConnectorAsyncTest {
    @Mock
    private SecretsManagerAsyncClient client;
    @Mock
    private SecretsManagerAsyncClientBuilder clientBuilder;
    private AWSSecretManagerConnectorAsync connector;

    @BeforeEach
    void setUp() {
        AWSSecretsManagerConfig config = AWSSecretsManagerConfig.builder()
                .cacheSeconds(5)
                .cacheSize(10)
                .region(Region.US_EAST_1)
                .endpoint("http://localhost.com")
                .build();

        doReturn(client).when(clientBuilder).build();
        connector = new AWSSecretManagerConnectorAsync(config, clientBuilder);
    }

    @Test
    void shouldReturnSecretModel() {
        when(client.getSecretValue(getSecretValueRequest("secretModelName")))
                .thenReturn(getResponse("{\"username\":\"root\",\"password\":\"123456789\"}", true));

        StepVerifier.create(connector.getSecret("secretModelName", SecretModelTest.class))
                .expectNextMatches(secretModelTest -> secretModelTest.username().equals("root")
                        && secretModelTest.password().equals("123456789"))
                .expectComplete()
                .verify();
    }

    @Test
    void shouldReturnStringSecretValue() {
        when(client.getSecretValue(getSecretValueRequest("stringSecretName")))
                .thenReturn(getResponse("secretValue", true));

        StepVerifier.create(connector.getSecret("stringSecretName"))
                .expectNext("secretValue")
                .expectComplete()
                .verify();
    }

    @Test
    void shouldThrowExceptionWhenSecretIsNotAString() {
        when(client.getSecretValue(getSecretValueRequest("secretName")))
                .thenReturn(getResponse(null, true));

        StepVerifier.create(connector.getSecret("secretName"))
                .expectSubscription()
                .expectErrorMatches(err -> err instanceof SecretException
                        && "Secret secretName has no string value".equals(err.getMessage()))
                .verify();
    }

    @Test
    void shouldThrowExceptionWhenSecretIsNull() {
        when(client.getSecretValue(getSecretValueRequest("secretName")))
                .thenReturn(getResponse(null, false));

        StepVerifier.create(connector.getSecret("secretName"))
                .expectSubscription()
                .expectErrorMatches(err -> err instanceof SecretException
                        && "Empty response from Secrets Manager for secret secretName".equals(err.getMessage()))
                .verify();
    }

    @Test
    void shouldThrowExceptionWhenSecretIsNonExistent() {
        when(client.getSecretValue(getSecretValueRequest("secretName")))
                .thenReturn(CompletableFuture.failedFuture(ResourceNotFoundException.builder()
                        .message("Secrets Manager can't find the specified secret not found.")
                        .build()));

        StepVerifier.create(connector.getSecret("secretName"))
                .expectErrorMatches(err ->
                        err instanceof SecretException
                                && err.getMessage().equals("Secrets Manager can't find the specified secret not found.")
                                && err.getCause() instanceof ResourceNotFoundException)
                .verify();
    }

    @Test
    void shouldThrowExceptionWhenRequestIsInvalid() {
        when(client.getSecretValue(getSecretValueRequest("secretNameF$1l")))
                .thenReturn(CompletableFuture.failedFuture(InvalidParameterException.builder()
                        .message("The parameter name or value is invalid.")
                        .build()));

        StepVerifier.create(connector.getSecret("secretNameF$1l"))
                .expectErrorMatches(err ->
                        err instanceof SecretException
                                && err.getMessage().equals("The parameter name or value is invalid.")
                                && err.getCause() instanceof InvalidParameterException)
                .verify();
    }

    @Test
    void shouldWrapSynchronousSdkErrorInSecretException() {
        when(client.getSecretValue(getSecretValueRequest("secretName")))
                .thenThrow(SdkClientException.create("Unable to build request"));

        StepVerifier.create(connector.getSecret("secretName"))
                .expectErrorMatches(err -> err instanceof SecretException
                        && "Unable to build request".equals(err.getMessage())
                        && err.getCause() instanceof SdkClientException)
                .verify();
    }

    @Test
    void shouldDeliverSecretToOtherCallersWhenOneCallerCancels() {
        CompletableFuture<GetSecretValueResponse> pending = new CompletableFuture<>();
        when(client.getSecretValue(getSecretValueRequest("sharedSecret"))).thenReturn(pending);

        Disposable cancelledCaller = connector.getSecret("sharedSecret").subscribe();

        StepVerifier.create(connector.getSecret("sharedSecret"))
                .then(cancelledCaller::dispose)
                .then(() -> pending.complete(GetSecretValueResponse.builder().secretString("value").build()))
                .expectNext("value")
                .verifyComplete();
        verify(client, times(1)).getSecretValue(any(GetSecretValueRequest.class));
    }

    @Test
    void shouldNotFailOtherCallersWhenOneCallerTimesOut() {
        CompletableFuture<GetSecretValueResponse> pending = new CompletableFuture<>();
        when(client.getSecretValue(getSecretValueRequest("sharedSecret"))).thenReturn(pending);

        StepVerifier.create(connector.getSecret("sharedSecret").timeout(Duration.ofMillis(50)))
                .expectError(TimeoutException.class)
                .verify(Duration.ofSeconds(5));

        StepVerifier.create(connector.getSecret("sharedSecret"))
                .then(() -> pending.complete(GetSecretValueResponse.builder().secretString("value").build()))
                .expectNext("value")
                .verifyComplete();
        verify(client, times(1)).getSecretValue(any(GetSecretValueRequest.class));
    }

    @Test
    void shouldStillDeliverErrorsToEveryCaller() {
        CompletableFuture<GetSecretValueResponse> pending = new CompletableFuture<>();
        when(client.getSecretValue(getSecretValueRequest("sharedSecret"))).thenReturn(pending);

        Disposable cancelledCaller = connector.getSecret("sharedSecret").subscribe(value -> { }, error -> { });

        StepVerifier.create(connector.getSecret("sharedSecret"))
                .then(cancelledCaller::dispose)
                .then(() -> pending.completeExceptionally(ResourceNotFoundException.builder().message("gone").build()))
                .expectErrorMatches(err -> err instanceof SecretException
                        && err.getCause() instanceof ResourceNotFoundException)
                .verify();
    }

    @Test
    void shouldEndAHungFetchAndFetchAgainOnTheNextCall() {
        CompletableFuture<GetSecretValueResponse> hung = new CompletableFuture<>();
        when(client.getSecretValue(getSecretValueRequest("hungSecret")))
                .thenReturn(hung)
                .thenReturn(CompletableFuture.completedFuture(
                        GetSecretValueResponse.builder().secretString("value").build()));

        StepVerifier.withVirtualTime(() -> connector.getSecret("hungSecret"))
                .expectSubscription()
                .thenAwait(AWSSecretManagerConnectorAsync.FETCH_TIMEOUT)
                .expectErrorMatches(err -> err instanceof SecretException
                        && err.getCause() instanceof TimeoutException)
                .verify(Duration.ofSeconds(5));
        assertTrue(hung.isCancelled(), "the hung SDK request is cancelled when the limit passes");

        StepVerifier.create(connector.getSecret("hungSecret"))
                .expectNext("value")
                .verifyComplete();
        verify(client, times(2)).getSecretValue(any(GetSecretValueRequest.class));
    }

    @Test
    void shouldKeepAFetchThatAnswersJustBeforeTheLimit() {
        CompletableFuture<GetSecretValueResponse> slow = new CompletableFuture<>();
        when(client.getSecretValue(getSecretValueRequest("slowSecret"))).thenReturn(slow);

        StepVerifier.withVirtualTime(() -> connector.getSecret("slowSecret"))
                .expectSubscription()
                .thenAwait(AWSSecretManagerConnectorAsync.FETCH_TIMEOUT.minusMillis(1))
                .then(() -> slow.complete(GetSecretValueResponse.builder().secretString("value").build()))
                .expectNext("value")
                .verifyComplete();

        StepVerifier.create(connector.getSecret("slowSecret"))
                .expectNext("value")
                .verifyComplete();
        verify(client, times(1)).getSecretValue(any(GetSecretValueRequest.class));
    }

    private GetSecretValueRequest getSecretValueRequest(String secretName) {
        return GetSecretValueRequest.builder().secretId(secretName).build();
    }

    private CompletableFuture<GetSecretValueResponse> getResponse(String data, boolean secretValue) {
        GetSecretValueResponse responseMock = secretValue ? GetSecretValueResponse.builder()
                .secretString(data)
                .build() : null;

        CompletableFuture<GetSecretValueResponse> secretResponse = new CompletableFuture<>();
        secretResponse.complete(responseMock);

        return secretResponse;
    }

    private record SecretModelTest(String username, String password) {
    }

}
