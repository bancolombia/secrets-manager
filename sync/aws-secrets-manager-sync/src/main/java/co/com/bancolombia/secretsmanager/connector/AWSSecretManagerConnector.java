package co.com.bancolombia.secretsmanager.connector;

import co.com.bancolombia.secretsmanager.api.GenericManager;
import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.commons.utils.GsonUtils;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerClient;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerClientBuilder;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse;

import java.net.URI;
import java.util.Optional;

public class AWSSecretManagerConnector implements GenericManager {

    private final SecretsManagerClient client;

    public AWSSecretManagerConnector(String region) {
        this.client = buildClient(SecretsManagerClient.builder(), region, Optional.empty());
    }

    /**
     * This constructor allows make a connection for a local instance of
     * AWS Secrets Manager, such as: LocalStack, Docker container, etc.
     *
     * @param endpoint : String uri connection
     * @param region   : Dummy region for Amazon SDK Client
     */
    public AWSSecretManagerConnector(String region, String endpoint) {
        this.client = buildClient(SecretsManagerClient.builder(), region, Optional.of(URI.create(endpoint)));
    }

    /**
     * For testing
     */
    public AWSSecretManagerConnector(String region, SecretsManagerClientBuilder builder) {
        this.client = buildClient(builder, region, Optional.empty());
    }

    @Override
    public String getSecret(String secretName) throws SecretException {
        return getSecretInternal(secretName);
    }

    @Override
    public <T> T getSecret(String secretName, Class<T> cls) throws SecretException {
        String data = this.getSecret(secretName);
        try {
            return GsonUtils.getInstance().stringToModel(data, cls);
        } catch (Exception e) {
            throw new SecretException(e.getMessage(), e);
        }
    }

    private String getSecretInternal(String secretName) throws SecretException {
        GetSecretValueRequest getSecretValueRequest = GetSecretValueRequest.builder().secretId(secretName).build();
        GetSecretValueResponse getSecretValueResult;

        try {
            getSecretValueResult = client.getSecretValue(getSecretValueRequest);
        } catch (Exception e) {
            throw new SecretException("Error retrieving secret " + secretName + ": "
                    + (e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName()), e);
        }

        if (getSecretValueResult == null) {
            throw new SecretException("Empty response from Secrets Manager for secret " + secretName);
        } else {
            if (getSecretValueResult.secretString() != null) {
                return getSecretValueResult.secretString();
            }
            throw new SecretException("Secret " + secretName + " has no string value");
        }
    }

    /**
     * Builds the AWS client using the AWS SDK default credentials provider chain
     * ({@link DefaultCredentialsProvider}).
     */
    private SecretsManagerClient buildClient(SecretsManagerClientBuilder builder, String region, Optional<URI> endpoint) {
        builder.credentialsProvider(DefaultCredentialsProvider.builder().build())
                .region(Region.of(region));
        endpoint.ifPresent(builder::endpointOverride);
        return builder.build();
    }

}
