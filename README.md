![](https://github.com/bancolombia/secrets-manager/workflows/Java%20CI%20with%20Gradle/badge.svg)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=bancolombia_secrets-manager&metric=alert_status)](https://sonarcloud.io/dashboard?id=bancolombia_secrets-manager)
[![Maintainability Rating](https://sonarcloud.io/api/project_badges/measure?project=bancolombia_secrets-manager&metric=sqale_rating)](https://sonarcloud.io/dashboard?id=bancolombia_secrets-manager)
[![codecov](https://codecov.io/gh/bancolombia/secrets-manager/branch/master/graph/badge.svg)](https://codecov.io/gh/bancolombia/secrets-manager)
[![GitHub license](https://img.shields.io/github/license/Naereen/StrapDown.js.svg)](https://github.com/bancolombia/secrets-manager/blob/master/LICENSE)
[![Scorecards supply-chain security](https://github.com/bancolombia/secrets-manager/actions/workflows/scorecards-analysis.yml/badge.svg)](https://github.com/bancolombia/secrets-manager/actions/workflows/scorecards-analysis.yml)

# Secrets Manager - Bancolombia

This library helps you to decouple your application of your secrets provider. It supports the following connectors to get secrets:

- AWS Secrets Manager Sync
- AWS Secrets Manager Async (Non blocking flows)
- AWS Parameter Store Sync
- AWS Parameter Store Async (Non blocking flows)
- Vault Sync
- Vault Async (Non blocking flows)
- File Secrets (E.g Kubernetes Secrets)
- Environment System Secrets (E.g Kubernetes Secrets)

## Table of contents

- [Compatibility](#compatibility)
- [Mapping JSON to your model](#mapping-json-to-your-model)
- [Sync connectors](#sync-connectors)
  - [AWS Secrets Manager](#aws-secrets-manager-sync)
  - [AWS Parameter Store](#aws-parameter-store-sync)
  - [Vault](#vault-sync)
  - [Environment variables](#environment-system-secrets)
  - [Files](#file-secrets)
- [Async connectors (Reactor)](#async-connectors-reactor)
  - [AWS Secrets Manager](#aws-secrets-manager-async)
  - [AWS Parameter Store](#aws-parameter-store-async)
  - [Vault](#vault-async)
- [Error handling](#error-handling)
- [How can I contribute?](#how-can-i-contribute)

## Compatibility

| Version       | Spring Boot | AWS Bom | Java | Status     |
|---------------|-------------|---------|------|------------|
| 4.5.x         | 4.x.x       | 2.x     | 17+  | Supported  |
| 4.0.x – 4.4.x | 3.x.x       | 2.x     | 17+  | Deprecated |
| 3.2.x         | 2.7.x       | 2.x     | 11+  | Deprecated |
| 3.0.x – 3.1.x | 2.x.x       | 2.x     | 8+   | Deprecated |

## Mapping JSON to your model

Applies to all the connectors, sync and async (AWS Secrets Manager, Vault, Parameter Store).

The secret is converted from `JSON` to your model (`POJO` or `record`) using `Gson` (not Jackson). Gson matches each
JSON key with the field name, so:

- If the key equals the field name, no annotation is needed. This also applies to nested JSON objects.
- If the key is different or has characters that are not valid in Java (`.`, `-`, `_`, etc.), you **must** use
  `@SerializedName`. Otherwise the field stays `null`.

```java
package co.com.bancolombia...;

import com.google.gson.annotations.SerializedName;

// Custom names: {"aes_key":"a","rsa_key":"b"}
public record DefineYourModel(
        @SerializedName("aes_key") String aesKey,
        @SerializedName("rsa_key") String rsaKey) {
}

// Nested JSON object: {"service":{"token":"a"}} (field names match the keys, no annotation required)
public record Service(String token) {}
public record Nested(Service service) {}

// Keys with dot, underscore or hyphen: {"service.token":"a"}, {"service_token":"a"}, {"service-token":"a"}
public record Dotted(@SerializedName("service.token") String token) {}
public record Underscore(@SerializedName("service_token") String token) {}
public record Hyphen(@SerializedName("service-token") String token) {}

// Mixed fields and several accepted keys for the same field
public record Mixed(String name, @SerializedName(value = "service.token", alternate = {"service_token"}) String token) {}
```

`@SerializedName` works on `record` components and regular classes, and it is also used to serialize back
(`modelToString`) with the same key.

> **Important:** Jackson annotations such as `@JsonProperty` are **ignored**. A model annotated only with
> `@JsonProperty("service.token")` will return `null`; use `@SerializedName("service.token")` instead.

> **Spring Boot:** The `gson` dependency is not exposed transitively, so to use `@SerializedName` in your models
> add it to your project, for example `implementation 'org.springframework.boot:spring-boot-starter-gson'` or `implementation 'com.google.code.gson:gson:<version>'`.

> You can find a default [AWSSecretDBModel](sync/aws-secrets-manager-sync/src/main/java/co/com/bancolombia/secretsmanager/model/AWSSecretDBModel.java)
> model that includes the default fields to connect to an RDS database.

## Sync connectors

### AWS Secrets Manager (Sync)

```groovy
dependencies {
    implementation 'com.github.bancolombia:aws-secrets-manager-sync:<version>'
}
```

```java
import co.com.bancolombia.secretsmanager.api.GenericManager;
import co.com.bancolombia.secretsmanager.connector.AWSSecretManagerConnector;

String REGION_SECRET = "us-east-1";
String NAME_SECRET = "secretName";
GenericManager connector = new AWSSecretManagerConnector(REGION_SECRET);

try {
    DefineYourModel secret = connector.getSecret(NAME_SECRET, DefineYourModel.class);
    ...
} catch(SecretException e) {
    ...
}
```

### AWS Parameter Store (Sync)

```groovy
dependencies {
    implementation 'com.github.bancolombia:aws-parameter-store-manager-sync:<version>'
}
```

> **Since 4.6.0:** parameters are read with `WithDecryption=true`, so `SecureString` values are returned in plain
> text. The credentials need `ssm:GetParameter` and, for `SecureString` parameters, `kms:Decrypt` on the KMS key that
> encrypts them.

```java
import co.com.bancolombia.secretsmanager.api.GenericManager;
import co.com.bancolombia.secretsmanager.connector.AWSParameterStoreConnector;

String REGION_PARAMETER = "us-east-1";
String NAME_PARAMETER = "parameterName";
GenericManager connector = new AWSParameterStoreConnector(REGION_PARAMETER);

try {
    String parameter = connector.getSecret(NAME_PARAMETER);
    ...
} catch(SecretException e) {
    ...
}
```

### Vault (Sync)

```groovy
dependencies {
    implementation 'com.github.bancolombia:vault-sync:<version>'
}
```

Define your configuration (the properties are described in [Vault configurations](#vault-configurations)):

```java
VaultSecretManagerConfigurator configurator = VaultSecretManagerConfigurator.builder()
        .withProperties(VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(8200)
                .ssl(false)
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")  // for authentication with vault
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxx") // for authentication with vault
                .build())
        .build();
```

Create the connector:

```java
GenericManager connector = configurator.getVaultClient();
```

Get the secret as String:

```java
String secret = connector.getSecret("my/secret/path");
// ... continue your sync flow
```

Get the secret deserialized:

```java
DBCredentials creds = connector.getSecret("my/database/credentials", DBCredentials.class);
// ... continue your sync flow
```

If the login with Vault fails (no auth method configured, AppRole or Kubernetes auth rejected, unreadable Kubernetes
token...), `getSecret` throws a `SecretException` with the login error and no request is sent to read the secret.

> **Note:** up to version 4.5.6, the login error was only logged and the secret was requested with an empty token, so
> the caller received the `403 permission denied` returned by Vault instead of the real login error. If you configure
> no auth method (`token`, `roleId`/`secretId` or `vaultRoleForK8sAuth`), `getSecret` now fails instead of sending
> the request without a token, as the async connector already does.

### Environment System Secrets

```groovy
dependencies {
    implementation 'com.github.bancolombia:env-secrets-manager:<version>'
}
```

No configuration is needed. `EnvConnector` reads the value of an environment variable of the process, using the
variable name as the secret name:

```java
import co.com.bancolombia.secretsmanager.api.GenericManager;
import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.connector.EnvConnector;

GenericManager connector = new EnvConnector();

try {
    String dbPassword = connector.getSecret("DB_PASSWORD"); // value of the DB_PASSWORD environment variable
    ...
} catch (SecretException e) {
    // the environment variable is not defined
}
```

- If the variable is not defined, a `SecretException` is thrown.
- `getSecret(name, Class)` is **not supported** and throws `UnsupportedOperationException`: the value is returned
  as a `String` and [Mapping JSON to your model](#mapping-json-to-your-model) does not apply.

### File Secrets

```groovy
dependencies {
    implementation 'com.github.bancolombia:file-secrets-manager:<version>'
}
```

`FileConnector` reads the content of a file, using the file name as the secret name. You only need to give the
directory where the secrets are stored (for example the directory where Docker or Kubernetes mount them):

```java
import co.com.bancolombia.secretsmanager.api.GenericManager;
import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import co.com.bancolombia.secretsmanager.connector.FileConnector;

// Directory with the secrets. A trailing separator is added if it is missing.
GenericManager connector = new FileConnector("/run/secrets/");

try {
    String dbPassword = connector.getSecret("db_password"); // content of /run/secrets/db_password
    ...
} catch (SecretException e) {
    // the directory or the file does not exist, or it cannot be read
}
```

- The directory can be any path, or one of the constants `FileConnector.PATH_DOCKER_LINUX` (`/run/secrets/`) and
  `FileConnector.PATH_DOCKER_WINDOWS` (`C:\ProgramData\Docker\secrets`).
- The whole file is returned as a `String` (UTF-8), with no trimming. If your file ends with a line break, it will be
  part of the value.
- If the file cannot be read, a `SecretException` is thrown.
- `getSecret(name, Class)` is **not supported** and throws `UnsupportedOperationException`: the value is returned
  as a `String` and [Mapping JSON to your model](#mapping-json-to-your-model) does not apply.

## Async connectors (Reactor)

Async connectors return `Mono` and require [Reactor Core](https://projectreactor.io/) in your project.

### AWS Secrets Manager (Async)

```groovy
dependencies {
    // Reactor Core is required!
    implementation group: 'io.projectreactor', name: 'reactor-core', version: '3.4.17'
    implementation 'com.github.bancolombia:aws-secrets-manager-async:<version>'
}
```

Define your configuration:

```java
// Default Config
AWSSecretsManagerConfig config = AWSSecretsManagerConfig.builder().build();

// Customized config
AWSSecretsManagerConfig config = AWSSecretsManagerConfig.builder()
        .region(Region.US_EAST_1) // define your region
        .cacheSeconds(600)        // define your cache time
        .cacheSize(300)           // define your cache size
        .endpoint("http://localhost:4566") // override the endpoint
        .build();
```

You can pass the following variables to `AWSSecretsManagerConfig`:

- **region**: AWS Region that you are using, **"us-east-1"** (North Virginia) is the default value.
- **cacheSeconds**: During this time the secret requested to AWS Secrets Manager will be saved in memory.
  The next requests to the same secret will be resolved from the cache. The default value is 0 (no cache).
- **cacheSize**: The maximum amount of secrets you want to save in cache. The default value is 0.
- **endpoint**: The AWS endpoint is the default value but you can override it if you want to test locally with
  LocalStack or other tools.

Create the connector:

```java
AWSSecretManagerConnectorAsync connector = new AWSSecretManagerConnectorAsync(config);
```

Get the secret as String:

```java
connector.getSecret("secretName")
    .doOnNext(System.out::println);
    // ... develop your async flow
```

Get the secret deserialized:

```java
connector.getSecret("secretName", DefineYourModel.class)
    .doOnNext(secret -> {
        // ... develop your async flow
    });
```

### AWS Parameter Store (Async)

```groovy
dependencies {
    // Reactor Core is required!
    implementation 'io.projectreactor:reactor-core:3.4.17'
    implementation 'com.github.bancolombia:aws-parameter-store-manager-async:<version>'
}
```

> **Since 4.6.0:** parameters are read with `WithDecryption=true`, so `SecureString` values are returned in plain
> text. The credentials need `ssm:GetParameter` and, for `SecureString` parameters, `kms:Decrypt` on the KMS key that
> encrypts them.

Define your configuration:

```java
// Default Config
AWSParameterStoreConfig config = AWSParameterStoreConfig.builder().build();

// Customized config
AWSParameterStoreConfig config = AWSParameterStoreConfig.builder()
        .region(Region.US_EAST_1) // define your region
        .cacheSeconds(600)        // define your cache time
        .cacheSize(300)           // define your cache size
        .endpoint("http://localhost:4566") // override the endpoint
        .build();
```

You can pass the following variables to `AWSParameterStoreConfig`:

- **region**: AWS Region that you are using, **"us-east-1"** (North Virginia) is the default value.
- **cacheSeconds**: During this time the parameter requested to AWS will be saved in memory.
  The next requests to the same parameter will be resolved from the cache. The default value is 0 (no cache).
- **cacheSize**: The maximum amount of parameters you want to save in cache. The default value is 0.
- **endpoint**: The AWS endpoint is the default value but you can override it if you want to test locally with
  LocalStack or other tools.

Create the connector:

```java
AWSParameterStoreConnectorAsync connector = new AWSParameterStoreConnectorAsync(config);
```

Get the secret as String:

```java
connector.getSecret("parameterName")
    .doOnNext(System.out::println);
    // ... develop your async flow
```

### Vault (Async)

```groovy
dependencies {
    // Reactor Core is required!
    implementation group: 'io.projectreactor', name: 'reactor-core', version: '3.4.17'
    implementation 'com.github.bancolombia:vault-async:<version>'
}
```

Define your configuration:

```java
VaultSecretManagerConfigurator configurator = VaultSecretManagerConfigurator.builder()
        .withProperties(VaultSecretsManagerProperties.builder()
                .host("localhost")
                .port(8200)
                .ssl(false)
                .roleId("65903d42-6dd4-2aa3-6a61-xxxxxxxxxx")  // for authentication with vault
                .secretId("0cce6d0b-e756-c12e-9729-xxxxxxxxx") // for authentication with vault
                .build())
        .build();
```

#### Vault configurations

You can pass the following variables to `VaultSecretsManagerProperties` (they apply to both Vault Sync and Vault Async):

- **host**: host name or IP address of the vault server. The default value is localhost.
- **port**: port number of the vault server. The default value is 8200.
- **ssl**: Defines if the connection to the vault server is secure or not. The default value is false.
- **token**: If you already have a token to interact with Vault API, you can pass it to the configurator.
  No auth is performed.

Authentication with vault can be done in two ways with this library:

- **roleId** and **secretId**: If AppRole auth is enabled, you can pass the roleId and secretId to the configurator.
  The library will authenticate with vault and obtain a token.
- **vaultRoleForK8sAuth**: If Kubernetes auth is enabled, you can pass here the vault role for which you would like to
  receive a token in the namespace for your app. For more information please refer to the
  [Kubernetes Auth Method](https://developer.hashicorp.com/vault/docs/auth/kubernetes) documentation.

For other configurations, you can use the `VaultSecretsManagerProperties` class.

##### Login token cache

The token obtained with AppRole or Kubernetes auth is cached and reused, configured with `authCacheProperties`
(default: `expireAfter` 600 seconds, `maxSize` 10):

- A token is cached until 80% of its lease (`lease_duration`) has passed, so it is replaced before Vault expires it,
  and never longer than `expireAfter`. `expireAfter` is therefore a maximum: a token whose lease is shorter is
  replaced sooner. A token without a lease (`lease_duration` 0) is cached for `expireAfter`.
- When Vault answers a secret read with `403`, the connector asks Vault whether the token is still valid
  (`auth/token/lookup-self`, allowed by Vault's `default` policy). Only if the token is invalid (expired or revoked)
  does it log in again and repeat the read once; otherwise the `403` is reported as a `SecretException`. The check,
  the new login and the repeated read take 5 seconds at most together: if they need longer, the `403` is reported.
  A token configured with `token` is never replaced.
- A token obtained less than 30 seconds ago is kept on a `403` without asking Vault, so a policy that denies the path
  does not cause a login per read. If the token's policies do not allow `lookup-self`, a denied read logs in again
  at most once every 30 seconds, and the `connector.VaultAuthenticator` logger warns each time.
  The other side of this window: a token that stops being valid within 30 seconds of its login (it is revoked, or
  it runs out of uses because the role sets `token_num_uses`) is not replaced until the window ends, so reads fail
  with `403` until then. With `token_num_uses`, each `lookup-self` check also takes one of the token's uses.

> **Since 4.6.0:** up to 4.5.6, the token was cached for `expireAfter` whatever its lease, and a token that Vault had
> already expired or revoked was kept until its cache entry expired.

Create the connector:

```java
GenericManagerAsync connector = configurator.getVaultClient();
```

Get the secret as String:

```java
connector.getSecret("my/secret/path")
    .doOnNext(System.out::println);
    // ... develop your async flow
```

Get the secret deserialized:

```java
connector.getSecret("my/database/credentials", DBCredentials.class)
    .doOnNext(secret -> {
        // ... develop your async flow
    });
```

## Error handling

All connectors report failures as `SecretException`: sync connectors throw it and async connectors emit it as the
`Mono` error. When the failure comes from another exception (AWS SDK, I/O, TLS, JSON...), that exception is kept as
the cause, so you can inspect its type and stack trace:

```java
connector.getSecret("secretName")
    .onErrorResume(SecretException.class, e -> {
        if (e.getCause() instanceof ResourceNotFoundException) {
            return Mono.just("default");
        }
        return Mono.error(e);
    });
```

> **Since 4.6.0:** the async AWS Parameter Store and Vault connectors emit `SecretException` instead of the raw
> SDK/IO exception (for example `ParameterNotFoundException` or `IOException`). If you match on those types
> (`onErrorResume(IOException.class, ...)`, `retryWhen` filters...), check `getCause()` instead.

The async connectors log each failure as a single line with the error message, using `java.util.logging`. The full
stack trace is not logged, because the exception (with its cause) is delivered to your code: log it there if you need
it. Logger names:

| Connector | Logger |
|-----------|--------|
| AWS Secrets Manager (Async) | `connector.AWSSecretManagerConnector` |
| AWS Parameter Store (Async) | `connector.AWSParameterStoreConnector` (before 4.6.0: `connector.AWSSecretManagerConnector`) |
| Vault (Async) | `connector.VaultSecretsManagerConnectorAsync`, `connector.VaultAuthenticator` |
| Vault (Sync) | `connector.VaultSecretsManagerConnectorSync`, `connector.VaultAuthenticator` |

## How can I contribute?

Great!!:

- Clone this repo
- Create a new feature branch
- Add new features or improvements
- Send us a Pull Request

### To Do

- New connectors for other services.
  - Key Vault Azure
- Improve our tests
