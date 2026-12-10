package co.com.bancolombia.secretsmanager.connector;

import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.model.AWSSecretDBModel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerClient;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerClientBuilder;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse;
import software.amazon.awssdk.services.secretsmanager.model.ResourceNotFoundException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * Represents an AWS Connector Test. It lets you test AWS Secrets Manager Connector Object.
 *
 * @author <a href="mailto:andmagom@bancolombia.com.co">Andrés Mauricio Gómez P.</a>
 */
@ExtendWith(MockitoExtension.class)
class AWSSecretManagerConnectorTest {
    @Mock
    private SecretsManagerClientBuilder builder;
    @Mock
    private SecretsManagerClient client;
    private AWSSecretManagerConnector connector;

    @Test
    void shouldConversionOk() throws SecretException {

        prepareClient("{\"username\":\"root\",\"password\":\"123456789\","
                + "\"engine\":\"oracle\",\""
                + "host\":\"jdbc:oracle:thin:@oauth-oracle.cufapur4ayuj"
                + ".us-east-1.rds.amazonaws.com:1521:ORCL\","
                + "\"port\":\"3306\",\"dbname\":\"ROOT\"}", true);

        connector = new AWSSecretManagerConnector("us-east-1", builder);

        AWSSecretDBModel model = connector.getSecret("SecretDBMock", AWSSecretDBModel.class);
        assertEquals("jdbc:oracle:thin:@oauth-oracle.cufapur4ayuj" +
                ".us-east-1.rds.amazonaws.com:1521:ORCL", model.getHost());
        assertEquals("oracle", model.getEngine());
        assertEquals("root", model.getUsername());
        assertEquals("123456789", model.getPassword());
        assertEquals("3306", model.getPort());
        assertEquals("ROOT", model.getDbname());
    }

    @Test
    void shouldConversionFail() {
        prepareClient("test", true);
        connector = new AWSSecretManagerConnector("us-east-1", builder);
        assertThrows(SecretException.class, () -> connector.getSecret("SecretDBFailMock", AWSSecretDBModel.class));
    }

    @Test
    void shouldGetStringSecret() throws SecretException {
        prepareClient("SecretValue", true);
        connector = new AWSSecretManagerConnector("us-east-1", builder);

        String secretValue = connector.getSecret("secretName");
        assertEquals("SecretValue", secretValue);
    }

    @Test
    void shouldThrowExceptionWhenSecretIsNotAString() {
        prepareClient(null, true);
        connector = new AWSSecretManagerConnector("us-east-1", builder);
        SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("secretName"));
        assertEquals("Secret secretName has no string value", ex.getMessage());
    }

    @Test
    void shouldThrowExceptionWhenSecretResultIsNull() {
        prepareClient(null, false);
        connector = new AWSSecretManagerConnector("us-east-1", builder);
        SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("secretName"));
        assertEquals("Empty response from Secrets Manager for secret secretName", ex.getMessage());
    }

    @Test
    void shouldThrowExceptionWhenSecretIsNonExistent() {
        prepareClient(null, false, false);
        connector = new AWSSecretManagerConnector("us-east-1", builder);

        when(client.getSecretValue(any(GetSecretValueRequest.class))).thenThrow(ResourceNotFoundException.class);

        SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("secretName"));
        assertInstanceOf(ResourceNotFoundException.class, ex.getCause());
        assertEquals("Error retrieving secret secretName: ResourceNotFoundException", ex.getMessage());
    }

    @Test
    void shouldThrowExceptionWhenSecretManagerFailsWithEndpoint() {
        prepareClient(null, false, false);
        connector = new AWSSecretManagerConnector("us-east-1", builder);

        when(client.getSecretValue(any(GetSecretValueRequest.class))).thenThrow(SdkClientException.class);

        SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("secretName"));
        assertInstanceOf(SdkClientException.class, ex.getCause());
        assertEquals("Error retrieving secret secretName: SdkClientException", ex.getMessage());
    }

    @Test
    void shouldNameTheSecretWhenTheSdkFails() {
        prepareClient(null, false, false);
        connector = new AWSSecretManagerConnector("us-east-1", builder);

        when(client.getSecretValue(any(GetSecretValueRequest.class)))
                .thenThrow(SdkClientException.create("Unable to execute HTTP request"));

        SecretException ex = assertThrows(SecretException.class, () -> connector.getSecret("secretName"));
        assertInstanceOf(SdkClientException.class, ex.getCause());
        assertEquals("Error retrieving secret secretName: Unable to execute HTTP request", ex.getMessage());
    }

    private void prepareClient(String data, boolean secretValue) {
        prepareClient(data, secretValue, true);
    }

    private void prepareClient(String data, boolean secretValue, boolean mockGetSecretValue) {
        GetSecretValueResponse responseMock = secretValue ? GetSecretValueResponse.builder()
                .secretString(data)
                .build() : null;

        when(builder.credentialsProvider(any())).thenReturn(builder);
        when(builder.region(any())).thenReturn(builder);
        when(builder.build()).thenReturn(client);
        if (mockGetSecretValue) {
            when(client.getSecretValue(any(GetSecretValueRequest.class))).thenReturn(responseMock);
        }
    }

}
