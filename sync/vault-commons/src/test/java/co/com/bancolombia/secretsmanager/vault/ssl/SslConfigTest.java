package co.com.bancolombia.secretsmanager.vault.ssl;

import co.com.bancolombia.secretsmanager.api.exceptions.SecretException;
import lombok.SneakyThrows;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.DataOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SslConfigTest {

    @SneakyThrows
    @Test
    void testLoadTrustStore() {
        URI trustStoreUri = getClass().getClassLoader().getResource("truststore.jks").toURI();
        File f = new File(trustStoreUri);
        SslConfig config = new SslConfig().trustStoreFile(f).build();
        assertNotNull(config);
        assertNotNull(config.getSslContext());
    }

    @Test
    void testHandleFailureToLoadTrustStore() {
        File f = new File("nofile.jks");
        SecretException ex = assertThrows(SecretException.class, () -> new SslConfig().trustStoreFile(f));
        assertInstanceOf(FileNotFoundException.class, ex.getCause());
        assertTrue(ex.getMessage().startsWith("Error reading trust store file: "));
    }

    @SneakyThrows
    @Test
    void testLoadPemCertificate() {
        URI certUri = getClass().getClassLoader().getResource("certificate.arm").toURI();
        File f = new File(certUri);
        SslConfig config = new SslConfig().pemFile(f).build();
        assertNotNull(config);
        assertNotNull(config.getSslContext());
    }

    @Test
    void testHandleFailureToLoadPemCertificate() {
        File f = new File("nofile.pem");
        SecretException ex = assertThrows(SecretException.class, () -> new SslConfig().pemFile(f));
        assertTrue(ex.getMessage().startsWith("Error reading PEM file: "));
    }

    @SneakyThrows
    @Test
    void testHandlePemFileThatIsNotACertificate(@TempDir Path dir) {
        File f = Files.writeString(dir.resolve("not-a-certificate.pem"), "not a certificate").toFile();
        SslConfig config = new SslConfig().pemFile(f);
        SecretException ex = assertThrows(SecretException.class, config::build);
        assertTrue(ex.getMessage().startsWith("Error parsing X.509 certificate: "));
    }

    @SneakyThrows
    @Test
    void testLoadKeyStore() {
        URI keyStoreUri = getClass().getClassLoader().getResource("keystore.jks").toURI();
        File f = new File(keyStoreUri);
        SslConfig config = new SslConfig().keyStoreFile(f, "changeit").build();
        assertNotNull(config);
        assertNotNull(config.getSslContext());
    }

    @Test
    void testHandleFailureToLoadKeyStore() {
        File f = new File("nofile.jks");
        SecretException ex = assertThrows(SecretException.class, () -> new SslConfig().keyStoreFile(f, "changeit"));
        assertTrue(ex.getMessage().startsWith("Error reading key store file: "));
    }

    @SneakyThrows
    @Test
    void testLoadKeyPem() {
        URI certUri = getClass().getClassLoader().getResource("client_cert.pem").toURI();
        File certFile = new File(certUri);

        File keyFile = generateTestKey(certFile.getParentFile().toString());

        SslConfig config = new SslConfig().clientKeyPemFile(keyFile)
                .clientPemFile(certFile).build();
        assertNotNull(config);
        assertNotNull(config.getSslContext());
    }

    @Test
    void testHandleFailureToLoadKeyPem() {
        File f = new File("nofile.pem");
        SecretException ex = assertThrows(SecretException.class, () -> new SslConfig().clientKeyPemFile(f));
        assertTrue(ex.getMessage().startsWith("Error reading client key PEM file: "));
    }

    @SneakyThrows
    private File generateTestKey(String dir) {
        //Creating KeyPair generator object
        KeyPairGenerator keyPairGen = KeyPairGenerator.getInstance("RSA");

        //Initializing the KeyPairGenerator
        keyPairGen.initialize(2048);

        //Generating the pair of keys
        KeyPair pair = keyPairGen.generateKeyPair();

        //Getting the private key from the key pair
        PrivateKey privKey = pair.getPrivate();

        String keypem = "-----BEGIN PRIVATE KEY-----\n" +
                Base64.getEncoder().encodeToString(privKey.getEncoded()) +
                "\n-----END PRIVATE KEY-----\n";

        File dest = new File(dir + File.separator + "rsaPrivateKey.pem");
        try (DataOutputStream dos = new DataOutputStream(new FileOutputStream(dest))) {
            dos.write(keypem.getBytes());
            dos.flush();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }

        return dest;
    }

}
