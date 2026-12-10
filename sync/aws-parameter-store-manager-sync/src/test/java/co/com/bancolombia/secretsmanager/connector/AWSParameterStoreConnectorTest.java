package co.com.bancolombia.secretsmanager.connector;

import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import software.amazon.awssdk.services.ssm.SsmClient;
import software.amazon.awssdk.services.ssm.SsmClientBuilder;
import software.amazon.awssdk.services.ssm.model.GetParameterRequest;
import software.amazon.awssdk.services.ssm.model.GetParameterResponse;
import software.amazon.awssdk.services.ssm.model.Parameter;
import software.amazon.awssdk.services.ssm.model.ParameterNotFoundException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AWSParameterStoreConnectorTest {
    @Mock
    private SsmClient client;
    @Mock
    private SsmClientBuilder builder;

    private AWSParameterStoreConnector connector;

    @Test
    void shouldGetStringSecret() throws SecretException {
        prepareClient("secretValue", true);
        connector = new AWSParameterStoreConnector("us-east-1", builder);
        String secretValue = connector.getSecret("secretName");
        assertEquals("secretValue", secretValue);
    }

    @Test
    void shouldRequestParameterWithDecryption() throws SecretException {
        prepareClient("secretValue", true);
        connector = new AWSParameterStoreConnector("us-east-1", builder);
        connector.getSecret("secretName");

        ArgumentCaptor<GetParameterRequest> captor = ArgumentCaptor.forClass(GetParameterRequest.class);
        verify(client).getParameter(captor.capture());
        assertEquals("secretName", captor.getValue().name());
        assertTrue(captor.getValue().withDecryption());
    }

    @Test
    void shouldThrowExceptionWhenParameterIsNull() {
        prepareClient(null, false, false);
        connector = new AWSParameterStoreConnector("us-east-1", builder);
        when(client.getParameter(any(GetParameterRequest.class))).thenReturn(GetParameterResponse.builder().build());

        SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("secretName"));
        assertEquals("Empty response from Parameter Store for parameter secretName", ex.getMessage());
    }

    @Test
    void shouldThrowExceptionWhenResponseIsNull() {
        prepareClient("secretValue", false);
        connector = new AWSParameterStoreConnector("us-east-1", builder);
        SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("secretName"));
        assertEquals("Empty response from Parameter Store for parameter secretName", ex.getMessage());
    }

    @Test
    void shouldThrowExceptionWhenParameterHasNoValue() {
        prepareClient(null, true);
        connector = new AWSParameterStoreConnector("us-east-1", builder);
        SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("secretName"));
        assertEquals("Parameter secretName has no value", ex.getMessage());
    }

    @Test
    void shouldThrowExceptionWhenNoApplySerialization() throws UnsupportedOperationException {
        connector = new AWSParameterStoreConnector("us-east-1", builder);
        assertThrows(UnsupportedOperationException.class, () -> connector.getSecret("secretName", Class.class));
    }

    @Test
    void shouldThrowExceptionWhenParameterNotFound() {
        prepareClient(null, false, false);
        connector = new AWSParameterStoreConnector("us-east-1", builder);

        when(client.getParameter(any(GetParameterRequest.class))).thenThrow(ParameterNotFoundException.class);

        SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("secretName"));
        assertInstanceOf(ParameterNotFoundException.class, ex.getCause());
        assertEquals("Error retrieving parameter secretName: ParameterNotFoundException", ex.getMessage());
    }

    @Test
    void shouldNameTheParameterWhenTheSdkFails() {
        prepareClient(null, false, false);
        connector = new AWSParameterStoreConnector("us-east-1", builder);

        when(client.getParameter(any(GetParameterRequest.class)))
                .thenThrow(ParameterNotFoundException.builder().message("Parameter not found").build());

        SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("secretName"));
        assertInstanceOf(ParameterNotFoundException.class, ex.getCause());
        assertEquals("Error retrieving parameter secretName: Parameter not found", ex.getMessage());
    }

    private void prepareClient(String data, boolean secretValue) {
        prepareClient(data, secretValue, true);
    }

    private void prepareClient(String data, boolean secretValue, boolean willCallGetParameter) {
        GetParameterResponse responseMock = secretValue ? GetParameterResponse.builder()
                .parameter(Parameter.builder().value(data).build())
                .build() : null;

        when(builder.credentialsProvider(any())).thenReturn(builder);
        when(builder.region(any())).thenReturn(builder);
        when(builder.build()).thenReturn(client);
        if (willCallGetParameter) {
            when(client.getParameter(any(GetParameterRequest.class))).thenReturn(responseMock);
        }
    }

}
