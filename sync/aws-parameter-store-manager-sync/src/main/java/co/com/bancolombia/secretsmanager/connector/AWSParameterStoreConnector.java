package co.com.bancolombia.secretsmanager.connector;

import co.com.bancolombia.secretsmanager.api.GenericManager;
import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.ssm.SsmClient;
import software.amazon.awssdk.services.ssm.SsmClientBuilder;
import software.amazon.awssdk.services.ssm.model.GetParameterRequest;
import software.amazon.awssdk.services.ssm.model.GetParameterResponse;

import java.net.URI;
import java.util.Optional;

public class AWSParameterStoreConnector implements GenericManager {
    private final SsmClient client;

    public AWSParameterStoreConnector(String region) {
        this.client = buildClient(SsmClient.builder(), region, Optional.empty());
    }

    /**
     * This constructor allows make a connection for a local instance of
     * AWS Parameter Store, such as: LocalStack, Docker container, etc.
     *
     * @param endpoint : String uri connection
     * @param region   : Dummy region for Amazon SDK Client
     */
    public AWSParameterStoreConnector(String region, String endpoint) {
        this.client = buildClient(SsmClient.builder(), region, Optional.of(URI.create(endpoint)));
    }

    /**
     * For testing
     */
    public AWSParameterStoreConnector(String region, SsmClientBuilder builder) {
        this.client = buildClient(builder, region, Optional.empty());
    }

    @Override
    public String getSecret(String secretName) throws SecretException {
        return getSecretInternal(secretName);
    }

    @Override
    public <T> T getSecret(String secretName, Class<T> cls) {
        throw new UnsupportedOperationException("Serialization doesn't apply for parameter store connector");
    }

    private String getSecretInternal(String secretName) throws SecretException {
        GetParameterRequest getParameterRequest = GetParameterRequest.builder()
                .name(secretName)
                .withDecryption(true)
                .build();
        GetParameterResponse getParameterResponse;

        try {
            getParameterResponse = client.getParameter(getParameterRequest);
        } catch (Exception e) {
            throw new SecretException("Error retrieving parameter " + secretName + ": "
                    + (e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName()), e);
        }

        if (getParameterResponse == null || getParameterResponse.parameter() == null) {
            throw new SecretException("Empty response from Parameter Store for parameter " + secretName);
        }
        String value = getParameterResponse.parameter().value();
        if (value == null) {
            throw new SecretException("Parameter " + secretName + " has no value");
        }
        return value;
    }

    /**
     * Builds the AWS client using the AWS SDK default credentials provider chain
     * ({@link DefaultCredentialsProvider}).
     */
    private SsmClient buildClient(SsmClientBuilder builder, String region, Optional<URI> endpoint) {
        builder.credentialsProvider(DefaultCredentialsProvider.builder().build());
        builder.region(Region.of(region));
        endpoint.ifPresent(builder::endpointOverride);
        return builder.build();
    }

}
