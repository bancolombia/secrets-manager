package co.com.bancolombia.secretsmanager.connector;

import co.com.bancolombia.secretsmanager.api.GenericManagerAsync;
import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.config.AWSParameterStoreConfig;
import com.github.benmanes.caffeine.cache.AsyncCache;
import com.github.benmanes.caffeine.cache.Caffeine;
import reactor.core.publisher.Mono;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.services.ssm.SsmAsyncClient;
import software.amazon.awssdk.services.ssm.SsmAsyncClientBuilder;
import software.amazon.awssdk.services.ssm.model.GetParameterRequest;
import software.amazon.awssdk.services.ssm.model.GetParameterResponse;

import java.net.URI;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;


public class AWSParameterStoreConnectorAsync implements GenericManagerAsync {

    private final AWSParameterStoreConfig config;
    private final SsmAsyncClient client;
    private final AsyncCache<String, String> cache;
    private final Logger logger = Logger.getLogger("connector.AWSParameterStoreConnector");

    public AWSParameterStoreConnectorAsync(AWSParameterStoreConfig config) {
        this.config = config;
        this.client = buildClient(SsmAsyncClient.builder());
        this.cache = initCache();
    }

    public AWSParameterStoreConnectorAsync(AWSParameterStoreConfig config, SsmAsyncClientBuilder builder) {
        this.config = config;
        this.client = buildClient(builder);
        this.cache = initCache();
    }

    @Override
    public Mono<String> getSecret(String secretName) {
        return Mono.fromFuture(cache.get(secretName,
                (s, executor) -> getSecretValue(secretName).toFuture().toCompletableFuture()));
    }

    @Override
    public <T> Mono<T> getSecret(String secretName, Class<T> cls) {
        return Mono.error(
                new UnsupportedOperationException("Serialization doesn't apply for parameter store connector")
        );
    }

    private Mono<String> getSecretValue(String secretName) {
        GetParameterRequest getParameterRequest = GetParameterRequest.builder()
                .name(secretName)
                .withDecryption(true)
                .build();
        return Mono.fromFuture(() -> client.getParameter(getParameterRequest))
                .mapNotNull(GetParameterResponse::parameter)
                .switchIfEmpty(Mono.defer(() -> Mono.error(
                        new SecretException("Empty response from Parameter Store for parameter " + secretName))))
                .flatMap(parameter -> Mono.justOrEmpty(parameter.value())
                        .switchIfEmpty(Mono.error(() ->
                                new SecretException("Parameter " + secretName + " has no value"))))
                .onErrorMap(e -> !(e instanceof SecretException), e -> new SecretException(
                        "Error retrieving parameter " + secretName + ": "
                                + (e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName()), e))
                .doOnError(err -> logger.warning(err.getMessage()));
    }

    /**
     * Builds the AWS client using the AWS SDK default credentials provider chain
     * ({@link DefaultCredentialsProvider}).
     */
    private SsmAsyncClient buildClient(SsmAsyncClientBuilder builder) {
        builder.credentialsProvider(DefaultCredentialsProvider.builder().build());
        builder.region(config.getRegion());
        if (!"".equals(config.getEndpoint())) {
            builder.endpointOverride(URI.create(config.getEndpoint()));
        }
        return builder.build();
    }

    private AsyncCache<String, String> initCache() {
        return Caffeine.newBuilder()
                .maximumSize(config.getCacheSize())
                .expireAfterWrite(config.getCacheSeconds(), TimeUnit.SECONDS)
                .buildAsync();
    }

}
