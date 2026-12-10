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
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;


public class AWSParameterStoreConnectorAsync implements GenericManagerAsync {

    /**
     * Upper bound for one fetch. The cached future is shared and callers cannot cancel it, so a fetch that hangs
     * must end on its own: it then fails, leaves the cache, and the next call fetches again.
     */
    static final Duration FETCH_TIMEOUT = Duration.ofSeconds(5);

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
        // The cached future is shared by concurrent callers: a caller that cancels must not cancel it for the others.
        return Mono.fromFuture(cache.get(secretName,
                (s, executor) -> getSecretValue(secretName).toFuture().toCompletableFuture()), true);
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
                .timeout(FETCH_TIMEOUT)
                .mapNotNull(GetParameterResponse::parameter)
                .switchIfEmpty(Mono.defer(() -> Mono.error(
                        new SecretException("Empty response from Parameter Store for parameter " + secretName))))
                .flatMap(parameter -> Mono.justOrEmpty(parameter.value())
                        .switchIfEmpty(Mono.error(() ->
                                new SecretException("Parameter " + secretName + " has no value"))))
                .onErrorMap(e -> !(e instanceof SecretException), e -> new SecretException(e.getMessage(), e))
                .doOnError(err -> logger.warning("Error retrieving the secret: " + err.getMessage()));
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
