package co.com.bancolombia.secretsmanager.connector;

import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.config.AWSParameterStoreConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.Disposable;
import reactor.test.StepVerifier;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ssm.SsmAsyncClient;
import software.amazon.awssdk.services.ssm.SsmAsyncClientBuilder;
import software.amazon.awssdk.services.ssm.model.GetParameterRequest;
import software.amazon.awssdk.services.ssm.model.GetParameterResponse;
import software.amazon.awssdk.services.ssm.model.Parameter;
import software.amazon.awssdk.services.ssm.model.ParameterNotFoundException;

import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeoutException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AWSParameterStoreConnectorAsyncTest {
    @Mock
    private SsmAsyncClient client;
    @Mock
    private SsmAsyncClientBuilder builder;
    private AWSParameterStoreConnectorAsync connector;
    private AWSParameterStoreConfig config;

    @BeforeEach
    void buildClient() {
        config = AWSParameterStoreConfig.builder()
                .cacheSeconds(1)
                .cacheSize(10)
                .region(Region.US_EAST_1)
                .endpoint("http://localhost.com")
                .build();
    }

    @Test
    void shouldGetStringSecret() {
        prepareClient("secretValue", true);
        StepVerifier.create(connector.getSecret("secretName"))
                .expectNext("secretValue").expectComplete().verify();
    }

    @Test
    void shouldRequestParameterWithDecryption() {
        prepareClient("secretValue", true);
        StepVerifier.create(connector.getSecret("secretName"))
                .expectNext("secretValue").expectComplete().verify();

        ArgumentCaptor<GetParameterRequest> captor = ArgumentCaptor.forClass(GetParameterRequest.class);
        verify(client).getParameter(captor.capture());
        assertEquals("secretName", captor.getValue().name());
        assertTrue(captor.getValue().withDecryption());
    }

    @Test
    void shouldThrowExceptionWhenParameterIsNull() {
        prepareClient(null, false, false);
        when(client.getParameter(any(GetParameterRequest.class)))
                .thenReturn(CompletableFuture.completedFuture(GetParameterResponse.builder().build()));

        StepVerifier.create(connector.getSecret("secretName"))
                .expectErrorMatches(err -> err instanceof SecretException
                        && "Empty response from Parameter Store for parameter secretName".equals(err.getMessage()))
                .verify();
    }

    @Test
    void shouldThrowExceptionWhenResponseIsNull() {
        prepareClient("secretValue", false);
        StepVerifier.create(connector.getSecret("secretName"))
                .expectSubscription()
                .expectErrorMatches(err -> err instanceof SecretException
                        && "Empty response from Parameter Store for parameter secretName".equals(err.getMessage()))
                .verify();
    }

    @Test
    void shouldThrowExceptionWhenParameterHasNoValue() {
        prepareClient(null, true);
        StepVerifier.create(connector.getSecret("secretName"))
                .expectSubscription()
                .expectErrorMatches(err -> err instanceof SecretException
                        && "Parameter secretName has no value".equals(err.getMessage()))
                .verify();
    }

    @Test
    void shouldThrowExceptionWhenNoApplySerialization() {
        prepareClient("secretValue", true, false);
        StepVerifier.create(connector.getSecret("secretName", Class.class))
                .expectSubscription()
                .verifyError(UnsupportedOperationException.class);
    }

    @Test
    void shouldWrapSdkErrorInSecretException() {
        prepareClient(null, false, false);
        when(client.getParameter(any(GetParameterRequest.class)))
                .thenReturn(CompletableFuture.failedFuture(ParameterNotFoundException.builder()
                        .message("Parameter not found")
                        .build()));

        StepVerifier.create(connector.getSecret("secretName"))
                .expectErrorMatches(err -> err instanceof SecretException
                        && "Parameter not found".equals(err.getMessage())
                        && err.getCause() instanceof ParameterNotFoundException)
                .verify();
    }

    @Test
    void shouldWrapSynchronousSdkErrorInSecretException() {
        prepareClient(null, false, false);
        when(client.getParameter(any(GetParameterRequest.class)))
                .thenThrow(SdkClientException.create("Unable to build request"));

        StepVerifier.create(connector.getSecret("secretName"))
                .expectErrorMatches(err -> err instanceof SecretException
                        && "Unable to build request".equals(err.getMessage())
                        && err.getCause() instanceof SdkClientException)
                .verify();
    }

    @Test
    void shouldDeliverSecretToOtherCallersWhenOneCallerCancels() {
        CompletableFuture<GetParameterResponse> pending = preparePendingClient();

        Disposable cancelledCaller = connector.getSecret("sharedSecret").subscribe();

        StepVerifier.create(connector.getSecret("sharedSecret"))
                .then(cancelledCaller::dispose)
                .then(() -> pending.complete(parameterResponse("value")))
                .expectNext("value")
                .verifyComplete();
        verify(client, times(1)).getParameter(any(GetParameterRequest.class));
    }

    @Test
    void shouldNotFailOtherCallersWhenOneCallerTimesOut() {
        CompletableFuture<GetParameterResponse> pending = preparePendingClient();

        StepVerifier.create(connector.getSecret("sharedSecret").timeout(Duration.ofMillis(50)))
                .expectError(TimeoutException.class)
                .verify(Duration.ofSeconds(5));

        StepVerifier.create(connector.getSecret("sharedSecret"))
                .then(() -> pending.complete(parameterResponse("value")))
                .expectNext("value")
                .verifyComplete();
        verify(client, times(1)).getParameter(any(GetParameterRequest.class));
    }

    @Test
    void shouldEndAHungFetchAndFetchAgainOnTheNextCall() {
        CompletableFuture<GetParameterResponse> hung = new CompletableFuture<>();
        prepareSequencedClient(hung, CompletableFuture.completedFuture(parameterResponse("value")));

        StepVerifier.withVirtualTime(() -> connector.getSecret("hungSecret"))
                .expectSubscription()
                .thenAwait(AWSParameterStoreConnectorAsync.FETCH_TIMEOUT)
                .expectErrorMatches(err -> err instanceof SecretException
                        && err.getCause() instanceof TimeoutException)
                .verify(Duration.ofSeconds(5));
        assertTrue(hung.isCancelled(), "the hung SDK request is cancelled when the limit passes");

        StepVerifier.create(connector.getSecret("hungSecret"))
                .expectNext("value")
                .verifyComplete();
        verify(client, times(2)).getParameter(any(GetParameterRequest.class));
    }

    @Test
    void shouldKeepAFetchThatAnswersJustBeforeTheLimit() {
        CompletableFuture<GetParameterResponse> slow = preparePendingClient();

        StepVerifier.withVirtualTime(() -> connector.getSecret("slowSecret"))
                .expectSubscription()
                .thenAwait(AWSParameterStoreConnectorAsync.FETCH_TIMEOUT.minusMillis(1))
                .then(() -> slow.complete(parameterResponse("value")))
                .expectNext("value")
                .verifyComplete();

        StepVerifier.create(connector.getSecret("slowSecret"))
                .expectNext("value")
                .verifyComplete();
        verify(client, times(1)).getParameter(any(GetParameterRequest.class));
    }

    private void prepareSequencedClient(CompletableFuture<GetParameterResponse> first,
                                        CompletableFuture<GetParameterResponse> second) {
        when(builder.credentialsProvider(any())).thenReturn(builder);
        when(builder.region(any())).thenReturn(builder);
        when(builder.build()).thenReturn(client);
        when(client.getParameter(any(GetParameterRequest.class))).thenReturn(first).thenReturn(second);
        connector = new AWSParameterStoreConnectorAsync(config, builder);
    }

    private CompletableFuture<GetParameterResponse> preparePendingClient() {
        CompletableFuture<GetParameterResponse> pending = new CompletableFuture<>();
        when(builder.credentialsProvider(any())).thenReturn(builder);
        when(builder.region(any())).thenReturn(builder);
        when(builder.build()).thenReturn(client);
        when(client.getParameter(any(GetParameterRequest.class))).thenReturn(pending);
        connector = new AWSParameterStoreConnectorAsync(config, builder);
        return pending;
    }

    private GetParameterResponse parameterResponse(String value) {
        return GetParameterResponse.builder().parameter(Parameter.builder().value(value).build()).build();
    }

    private void prepareClient(String data, boolean secretValue) {
        prepareClient(data, secretValue, true);
    }
    private void prepareClient(String data, boolean secretValue, boolean willCallGetParameter) {
        GetParameterResponse responseMock = secretValue ? GetParameterResponse.builder()
                .parameter(Parameter.builder().value(data).build())
                .build() : null;
        CompletableFuture<GetParameterResponse> completableFuture = new CompletableFuture<>();
        completableFuture.complete(responseMock);

        when(builder.credentialsProvider(any())).thenReturn(builder);
        when(builder.region(any())).thenReturn(builder);
        when(builder.build()).thenReturn(client);

        if (willCallGetParameter) {
            when(client.getParameter(any(GetParameterRequest.class))).thenReturn(completableFuture);
        }
        connector = new AWSParameterStoreConnectorAsync(config, builder);
    }

}
