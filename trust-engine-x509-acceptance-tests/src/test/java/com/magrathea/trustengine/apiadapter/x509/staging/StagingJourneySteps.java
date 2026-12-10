package com.magrathea.trustengine.apiadapter.x509.staging;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.CRLReason;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.sql.DriverManager;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import tools.jackson.databind.json.JsonMapper;

public final class StagingJourneySteps {
    private static final String OPERATOR = "operator:operator-staging-test-password";
    private static final String READER = "reader:reader-staging-test-password";
    private static final String ROOT_ID = "60b72fb6-0638-4e16-91f9-ab559cb88b36";
    private static final String ISSUER_ID = "382640ef-6d3e-4e43-801b-f9b9350dbfdc";
    private static final String ENROLL = "/api/staging/v1/certificates";
    private static final String HAL_JSON = "application/hal+json";
    private static final String PKCS10 = "application/pkcs10";
    private static final String PROFILE_SET = System.getProperty("pki.staging.profileSet", "ecdsa-p256");
    private static final boolean ML_DSA_PILOT = PROFILE_SET.equals("mldsa-65-lab");
    private static final boolean SLH_DSA = PROFILE_SET.equals("slhdsa-shake-256f-lab");
    private static final byte[] REVOKE = "{\"reason\":\"KEY_COMPROMISE\"}".getBytes(StandardCharsets.UTF_8);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(15);

    private final String runId = UUID.randomUUID().toString();
    private final String container = "magrathea-pki-journey-" + runId;
    private final JsonMapper json = JsonMapper.builder().build();
    private Path work;
    private Path state;
    private Path config;
    private String image;
    private HttpClient client;
    private URI base;
    private byte[] csr;
    private boolean softwareMode;
    private static final String REPLACEMENT_ISSUER = "98ad49fe-1d92-440b-9a65-47c684ce1ae1";
    private String expectedIssuer = ISSUER_ID;
    private String priorCrl;
    private String priorChain;
    private List<X509Certificate> originalChain;
    private byte[] originalChainPem;
    private String serial;
    private String chainPath;
    private String revokePath;
    private String crlPath;
    private byte[] chainBefore;
    private List<X509Certificate> chain;
    private List<HttpResponse<byte[]>> refused;
    private State beforeRefusal;

    @When("an operator opens the packaged private CA console")
    @When("a reader opens the packaged private CA console")
    public void openPackagedConsole() throws Exception {
        var request = HttpRequest.newBuilder(base.resolve("/pki/")).GET().build();
        var result = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, result.statusCode(), "The console must be available before signing in");
        assertTrue(result.body().contains("<title>Magrathea PKI</title>"));
    }

    @Given("an operator has issued more certificates than fit on one console page")
    public void prepareConsoleCertificate() throws Exception {
        for (int index = 0; index < 26; index++) enroll();
    }

    @Then("the operator can sign in, submit a CSR, download its chain and revoke it")
    public void operateConsole() throws Exception {
        runConsole(OPERATOR);
        var persisted = state();
        assertEquals(1, persisted.certificates());
        assertEquals(1, persisted.revocations());
        serial = persisted.certificateSerials();
        chainPath = ENROLL + "/" + expectedIssuer + "/" + serial + "/chain";
        verifyConsoleDownloads(true);
    }

    @Then("the browser shows the committed issuance and revocation evidence")
    public void verifyBrowserAudit() throws Exception {
        assertEquals(List.of("ISSUED:operator", "REVOKED:operator"), audit());
    }

    @Then("the reader can page through certificates and download their chain and CRL")
    public void readConsole() throws Exception {
        var before = state();
        runConsole(READER);
        verifyConsoleDownloads(false);
        assertEquals(before, state());
    }

    @Then("anonymous access and reader mutation and audit requests are denied")
    public void protectConsole() throws Exception {
        for (String endpoint : List.of(ENROLL, "/api/staging/v1/console/session", "/api/staging/v1/console/audit")) {
            assertEquals(401, get(endpoint, null).statusCode());
        }
        String auditEndpoint = "/api/staging/v1/console/audit";
        assertEquals(403, get(auditEndpoint, READER).statusCode());
        var firstAudit = json.readTree(get(auditEndpoint, OPERATOR).body());
        assertEquals(25, firstAudit.path("_embedded").path("entries").size());
        String nextAudit = firstAudit.path("_links").path("next").path("href").asText();
        var lastAudit = json.readTree(get(nextAudit, OPERATOR).body());
        assertEquals(1, lastAudit.path("_embedded").path("entries").size());
        assertTrue(lastAudit.path("_links").path("next").isMissingNode());
        assertEquals(400, get(ENROLL + "?through=9223372036854775808", READER).statusCode());
        sendForbiddenRequests(null);
        assertRefused(401);
        sendForbiddenRequests(READER);
        assertRefused(403);
    }

    private void runConsole(String credentials) throws Exception {
        var request = Files.write(work.resolve("browser.csr"), csr);
        var script = Path.of("../web-ui/e2e/private-ca-console.mjs").toAbsolutePath().normalize();
        var output = work.resolve("browser.log");
        var builder = new ProcessBuilder("node", script.toString())
                .redirectErrorStream(true).redirectOutput(output.toFile());
        var environment = builder.environment();
        environment.put("PKI_CONSOLE_URL", base.toString());
        environment.put("PKI_CONSOLE_CREDENTIALS", credentials);
        environment.put("PKI_CONSOLE_CSR", request.toString());
        environment.put("PKI_CONSOLE_ARTIFACTS", work.toString());
        if (serial != null) environment.put("PKI_CONSOLE_SERIAL", serial);
        String screenshots = System.getProperty("pki.console.screenshots");
        if (screenshots != null) environment.put("PKI_CONSOLE_SCREENSHOTS", screenshots);
        var process = builder.start();
        if (!process.waitFor(50, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError("Browser journey timed out: " + output);
        }
        assertEquals(0, process.exitValue(), Files.readString(output));
    }

    private void verifyConsoleDownloads(boolean revoked) throws Exception {
        verifyChain();
        assertArrayEquals(chainBefore, Files.readAllBytes(work.resolve("browser-chain.pem")));
        try (var bytes = Files.newInputStream(work.resolve("browser-issuer.crl"))) {
            var crl = (X509CRL) CertificateFactory.getInstance("X.509").generateCRL(bytes);
            crl.verify(chain.get(1).getPublicKey());
            assertEquals(chain.get(1).getSubjectX500Principal(), crl.getIssuerX500Principal());
            var entry = crl.getRevokedCertificate(chain.getFirst());
            assertEquals(revoked, entry != null);
            if (entry != null) assertEquals(CRLReason.KEY_COMPROMISE, entry.getRevocationReason());
        }
    }

    @Given("the authenticated software CA is running with an authorized wrapping key")
    public void startSoftware() throws Exception {
        softwareMode = true;
        start();
    }

    @When("the operator issues and revokes a certificate")
    public void issueAndRevokeSoftware() throws Exception {
        enroll();
        verifyChain();
        var result = post(revokePath, "application/json", REVOKE, OPERATOR);
        assertEquals(200, result.statusCode());
    }

    @When("an approved backup is restored onto a fresh state volume")
    public void restoreSoftwareBackup() throws Exception {
        var originalState = state;
        var backup = work.resolve("backup");
        var restored = work.resolve("restored");
        var script = Path.of("../scripts/private-pki-software-backup").toAbsolutePath().normalize().toString();
        var liveBackup = work.resolve("live-backup");
        var refusal = new ProcessBuilder(script, "backup", originalState.toString(), liveBackup.toString())
                .redirectErrorStream(true).redirectOutput(work.resolve("live-backup.log").toFile()).start();
        if (!refusal.waitFor(10, TimeUnit.SECONDS)) {
            refusal.destroyForcibly();
            throw new AssertionError("Backup waited for the live service lock");
        }
        assertTrue(refusal.exitValue() != 0 && Files.notExists(liveBackup));
        checked("stop", "podman", "stop", "-t", "5", container);
        checked("backup", script, "backup", originalState.toString(), backup.toString());
        assertTrue(Files.notExists(backup.resolve("wrapping.key")));
        checked("restore", script, "restore", backup.toString(), restored.toString());
        assertTrue(Files.isRegularFile(restored.resolve("kms-encrypted-custody.sqlite")));
        assertTrue(Files.notExists(restored.resolve("custody")));
        state = restored;
    }

    @When("the operator rotates the wrapping key on the restored volume")
    public void rotateRestoredWrappingKey() throws Exception {
        var next = config.resolve("replacement.key");
        var bytes = new byte[32];
        new java.security.SecureRandom().nextBytes(bytes);
        Files.write(next, bytes);
        java.util.Arrays.fill(bytes, (byte) 0);
        Files.setPosixFilePermissions(next, PosixFilePermissions.fromString("r--------"));
        checked("rotate-master", "podman", "run", "--pull=never", "--rm", "--network", "none",
                "--userns=keep-id:uid=10001,gid=10001", "--user", "10001:10001", "--security-opt", "label=disable",
                "--volume", state + ":/staging-state", "--volume", config + ":/staging-config:ro", image,
                "rotate-software-wrapping-key", "/staging-state", "/staging-config/wrapping.key",
                "/staging-config/replacement.key", "/app/profiles/kms/software-custody/aes-256-gcm-hkdf-sha256.yaml");
        var configuration = config.resolve("application.properties");
        Files.writeString(configuration, Files.readString(configuration)
                .replace("/staging-config/wrapping.key", "/staging-config/replacement.key"));
        launch();
    }

    @When("the service is replaced with a new issuing CA and an approved retained issuer")
    public void rotateIssuer() throws Exception {
        priorCrl = crlPath;
        priorChain = chainPath;
        originalChain = chain;
        originalChainPem = chainBefore;
        checked("stop", "podman", "stop", "-t", "5", container);
        var configFile = config.resolve("application.properties");
        var revised = Files.readString(configFile)
                .replace("magrathea.staging.intermediate-id=" + ISSUER_ID,
                        "magrathea.staging.intermediate-id=" + REPLACEMENT_ISSUER)
                + "\nmagrathea.software.retained-issuer-ids=" + ISSUER_ID + "\n";
        Files.writeString(configFile, revised);
        expectedIssuer = REPLACEMENT_ISSUER;
        launch();
    }

    @Then("new issuance uses the replacement issuer and the same trusted root")
    public void verifyIssuerRotation() throws Exception {
        var originalSerial = new java.math.BigInteger(serial);
        enroll();
        verifyChain();
        assertTrue(new java.math.BigInteger(serial).compareTo(originalSerial) > 0);
        assertArrayEquals(originalChain.get(2).getEncoded(), chain.get(2).getEncoded());
        assertFalse(java.util.Arrays.equals(originalChain.get(1).getPublicKey().getEncoded(),
                chain.get(1).getPublicKey().getEncoded()));
    }

    @Then("the retired issuer still signs a CRL for its revoked certificate")
    public void verifyRetainedCrl() throws Exception {
        var updated = get(priorCrl, READER);
        assertEquals(200, updated.statusCode());
        var crl = (X509CRL) CertificateFactory.getInstance("X.509")
                .generateCRL(new ByteArrayInputStream(updated.body()));
        crl.verify(originalChain.get(1).getPublicKey());
        assertTrue(crl.isRevoked(originalChain.getFirst()));
        var retainedChain = get(priorChain, READER);
        assertEquals(200, retainedChain.statusCode());
        assertArrayEquals(originalChainPem, retainedChain.body());
    }

    @Then("the replacement instance validates the original chain and retains its revocation")
    public void verifyRestoredSoftware() throws Exception {
        sameChain();
        verifyRevocation();
    }

    @Then("issuance after restore preserves the issuing identity and allocates a fresh serial number")
    public void issueAfterSoftwareRestore() throws Exception {
        var firstSerial = new java.math.BigInteger(serial);
        var originalChain = chain;
        enroll();
        verifyChain();
        assertTrue(new java.math.BigInteger(serial).compareTo(firstSerial) > 0);
        assertArrayEquals(originalChain.get(1).getEncoded(), chain.get(1).getEncoded());
        assertArrayEquals(originalChain.get(2).getEncoded(), chain.get(2).getEncoded());
    }

    @Then("the retained audit evidence identifies the authenticated issuance and revocation actors")
    public void verifySoftwareAudit() throws Exception {
        assertEquals(List.of("ISSUED:operator", "REVOKED:operator", "ISSUED:operator"), audit());
    }

    @Then("the replacement refuses to start without the authorized wrapping key")
    public void refuseMissingSoftwareKey() throws Exception {
        checked("stop", "podman", "stop", "-t", "5", container);
        var log = work.resolve("missing-key.log");
        var command = new ProcessBuilder("podman", "run", "--pull=never", "--rm", "--network", "none",
                "--userns=keep-id:uid=10001,gid=10001", "--user", "10001:10001", "--security-opt", "label=disable",
                "--volume", state + ":/staging-state", "--volume", config + ":/staging-config:ro", image,
                "--spring.profiles.active=private-pki-software",
                "--spring.config.additional-location=file:/staging-config/",
                "--magrathea.software.wrapping-key-file=/staging-config/missing.key");
        var process = command.redirectErrorStream(true).redirectOutput(log.toFile()).start();
        if (!process.waitFor(30, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError("Startup did not fail when the software wrapping key was unavailable");
        }
        assertTrue(process.exitValue() != 0);
        assertTrue(Files.readString(log).contains("Encrypted software custody is unavailable"));
    }

    @Then("those requests cannot change certificate state or append successful operation evidence")
    public void noUnauthorizedSoftwareAudit() throws Exception {
        assertEquals(List.of("ISSUED:operator"), audit());
    }

    @When("the audit store cannot commit further successful operations")
    public void failAuditWrite() throws Exception {
        try (var db = DriverManager.getConnection("jdbc:sqlite:" + state.resolve("pki-state.sqlite").toUri());
                var statement = db.createStatement()) {
            statement.execute("""
                    CREATE TRIGGER reject_test_evidence BEFORE INSERT ON private_certificate_audit
                    BEGIN SELECT RAISE(ABORT, 'Injected audit write failure'); END
                    """);
        }
    }

    @Then("issuance and revocation fail with no new certificates or revocation facts")
    public void requireAtomicCertificateAudit() throws Exception {
        assertEquals(503, post(ENROLL, PKCS10, csr, OPERATOR).statusCode());
        assertEquals(503, post(revokePath, "application/json", REVOKE, OPERATOR).statusCode());
        var retained = state();
        assertEquals(1, retained.certificates());
        assertEquals(0, retained.revocations());
        assertEquals(serial, retained.certificateSerials());
        assertEquals(List.of("ISSUED:operator"), audit());
    }

    private List<String> audit() throws Exception {
        var result = new java.util.ArrayList<String>();
        try (var db = DriverManager.getConnection("jdbc:sqlite:" + state.resolve("pki-state.sqlite").toUri() + "?mode=ro");
                var query = db.createStatement(); var row = query.executeQuery("""
                        SELECT operation, actor FROM private_certificate_audit ORDER BY rowid
                        """)) {
            while (row.next()) result.add(row.getString(1) + ":" + row.getString(2));
        }
        return List.copyOf(result);
    }

    @When("an unauthenticated client and a reader attempt issuance and revocation")
    public void rejectSoftwareMutations() throws Exception {
        enroll();
        sendForbiddenRequests(null);
        authenticationRequired();
        sendForbiddenRequests(READER);
        accessDenied();
    }

    @Given("the private PKI staging image is running with durable state and an authorized operator")
    public void start() throws Exception {
        image = System.getProperty("pki.staging.image");
        assertNotNull(image, "Set pki.staging.image to the locally built server API image");
        var directoryMode = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"));
        work = Files.createTempDirectory("pki-staging-journey-", directoryMode);
        state = Files.createDirectory(work.resolve("state"), directoryMode);
        config = Files.createDirectory(work.resolve("config"), directoryMode);
        String password = UUID.randomUUID().toString();
        var keytool = Path.of(System.getProperty("java.home"), "bin", "keytool");
        var store = config.resolve("server.p12");
        checked("keytool", keytool.toString(), "-genkeypair", "-noprompt", "-alias", "server",
                "-storetype", "PKCS12", "-keystore", store.toString(), "-storepass", password, "-keypass", password,
                "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=localhost",
                "-ext", "SAN=ip:127.0.0.1", "-validity", "2");
        var identity = KeyStore.getInstance(store.toFile(), password.toCharArray());
        var trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("staging-transport", identity.getCertificate("server"));
        var trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagers.init(trust);
        var ssl = SSLContext.getInstance("TLS");
        ssl.init(null, trustManagers.getTrustManagers(), null);
        client = HttpClient.newBuilder().sslContext(ssl).connectTimeout(Duration.ofSeconds(2)).build();
        var masterKey = config.resolve("wrapping.key");
        if (softwareMode) {
            var randomKey = new byte[32];
            new java.security.SecureRandom().nextBytes(randomKey);
            Files.write(masterKey, randomKey);
            java.util.Arrays.fill(randomKey, (byte) 0);
            Files.setPosixFilePermissions(masterKey, PosixFilePermissions.fromString("r--------"));
        }
        var properties = config.resolve("application.properties");
        Files.createFile(properties, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.writeString(properties, """
                server.port=8080
                server.ssl.enabled=true
                server.ssl.key-store=file:/staging-config/server.p12
                server.ssl.key-store-type=PKCS12
                server.ssl.key-store-password=%s
                magrathea.staging.state-directory=/staging-state
                magrathea.staging.profile-directory=/app/profiles
                magrathea.software.wrapping-key-file=/staging-config/wrapping.key
                magrathea.staging.profile-set=%s
                magrathea.staging.acknowledge-plaintext-custody=true
                magrathea.staging.root-id=%s
                magrathea.staging.intermediate-id=%s
                magrathea.staging.operator-username=operator
                magrathea.staging.operator-password-hash=$2a$10$AJapepdIBteHQn8CZ8HXs.M2vaLJlnt/6g6qvLd6lr03BEJ6JRyHm
                magrathea.staging.reader-username=reader
                magrathea.staging.reader-password-hash=$2a$10$saj.DA1TAzmVuwjk0SOC6emT.xxC9HmBamRGTEvk5vjGNrEhjBvSi
                """.formatted(password, PROFILE_SET, ROOT_ID, ISSUER_ID));
        var signer = new JcaContentSignerBuilder(ML_DSA_PILOT ? "ML-DSA-65"
                : SLH_DSA ? "SLH-DSA-SHAKE-256f" : "SHA256withECDSA");
        KeyPairGenerator keys;
        if (SLH_DSA) {
            var provider = new BouncyCastleProvider();
            keys = KeyPairGenerator.getInstance("SLH-DSA-SHAKE-256f", provider);
            signer.setProvider(provider);
        } else {
            keys = KeyPairGenerator.getInstance(ML_DSA_PILOT ? "ML-DSA-65" : "EC");
            if (!ML_DSA_PILOT) keys.initialize(256);
        }
        var subject = keys.generateKeyPair();
        csr = new JcaPKCS10CertificationRequestBuilder(new X500Principal("CN=Staging Journey Client"), subject.getPublic())
                .build(signer.build(subject.getPrivate())).getEncoded();
        launch();
    }

    private void launch() throws Exception {
        checked("start", "podman", "run", "--pull=never", "--rm", "-d", "--name", container,
                "--userns=keep-id:uid=10001,gid=10001", "--user", "10001:10001",
                "--security-opt", "label=disable", "--publish", "127.0.0.1::8080",
                "--volume", state + ":/staging-state", "--volume", config + ":/staging-config:ro", image,
                "--spring.profiles.active=" + (softwareMode ? "private-pki-software" : "private-pki-staging"),
                "--spring.config.additional-location=file:/staging-config/");
        String mapped = checked("port", "podman", "port", container, "8080/tcp").strip();
        base = URI.create("https://" + mapped);
        Instant deadline = Instant.now().plusSeconds(35);
        do {
            try {
                if (get("/actuator/health", null).statusCode() == 200) return;
            } catch (java.io.IOException starting) {
                // The mapped port may open before the HTTPS listener is ready.
            }
            Thread.sleep(250);
        } while (Instant.now().isBefore(deadline));
        throw new AssertionError(checked("startup-logs", "podman", "logs", container));
    }

    @When("the operator submits a valid PKCS#10 CSR")
    public void enroll() throws Exception {
        var response = post(ENROLL, PKCS10, csr, OPERATOR);
        assertEquals(201, response.statusCode(), "Authorized enrollment must issue and commit a certificate");
        assertEquals(HAL_JSON, response.headers().firstValue("Content-Type").orElseThrow());
        var body = json.readTree(response.body());
        assertEquals(expectedIssuer, body.path("issuerId").asText());
        serial = body.path("serial").asText();
        assertTrue(serial.matches("[1-9][0-9]*"));
        assertTrue(body.path("csrProofRevision").asText().matches("sha256:[0-9a-f]{64}"));
        assertTrue(body.path("issuerSigningRevision").asText().matches("sha256:[0-9a-f]{64}"));
        var links = body.path("_links");
        chainPath = links.path("certificate-chain").path("href").asText();
        revokePath = links.path("revoke").path("href").asText();
        crlPath = links.path("crl").path("href").asText();
    }

    @Then("the operator can retrieve and independently validate the end-entity, issuer and root chain")
    public void verifyChain() throws Exception {
        var response = get(chainPath, OPERATOR);
        assertEquals(200, response.statusCode());
        chainBefore = response.body();
        chain = CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(chainBefore))
                .stream().map(X509Certificate.class::cast).toList();
        assertEquals(3, chain.size());
        assertEquals(serial, chain.get(0).getSerialNumber().toString());
        assertEquals("CN=Staging Journey Client", chain.get(0).getSubjectX500Principal().getName());
        assertEquals(List.of("1.3.6.1.5.5.7.3.2"), chain.get(0).getExtendedKeyUsage());
        if (ML_DSA_PILOT) {
            for (var certificate : chain) {
                assertEquals("2.16.840.1.101.3.4.3.18", certificate.getSigAlgOID());
                assertEquals("2.16.840.1.101.3.4.3.18",
                        SubjectPublicKeyInfo.getInstance(certificate.getPublicKey().getEncoded())
                                .getAlgorithm().getAlgorithm().getId());
            }
        }
        if (SLH_DSA) {
            for (int i = 0; i < chain.size(); i++) {
                assertEquals("2.16.840.1.101.3.4.3.31", chain.get(i).getSigAlgOID());
                writePem(List.of("leaf.pem", "issuer.pem", "root.pem").get(i),
                        new X509CertificateHolder(chain.get(i).getEncoded()));
            }
            assertEquals(0, verifySlhWithOpenSsl(false).exit());
        } else {
            chain.get(2).verify(chain.get(2).getPublicKey());
            validateChain(null);
        }
    }

    @When("the operator revokes the issued certificate and replaces the instance with the same durable state")
    public void revokeAndReplace() throws Exception {
        var response = post(revokePath, "application/json", REVOKE, OPERATOR);
        assertEquals(200, response.statusCode());
        assertEquals("KEY_COMPROMISE", json.readTree(response.body()).path("reason").asText());
        String original = checked("original-id", "podman", "inspect", "--format", "{{.Id}}", container).strip();
        checked("stop", "podman", "stop", "-t", "5", container);
        launch();
        assertTrue(!original.equals(checked("replacement-id", "podman", "inspect", "--format", "{{.Id}}", container).strip()));
    }

    @Then("the certificate and issuer still resolve by their stable identities")
    public void sameChain() throws Exception {
        var response = get(chainPath, READER);
        assertEquals(200, response.statusCode());
        assertArrayEquals(chainBefore, response.body());
    }

    @Then("an independently verified CRL contains the revoked serial and reason")
    public void verifyRevocation() throws Exception {
        var response = get(crlPath, READER);
        assertEquals(200, response.statusCode());
        var crl = (X509CRL) CertificateFactory.getInstance("X.509")
                .generateCRL(new ByteArrayInputStream(response.body()));
        if (ML_DSA_PILOT) assertEquals("2.16.840.1.101.3.4.3.18", crl.getSigAlgOID());
        if (!SLH_DSA) crl.verify(chain.get(1).getPublicKey());
        assertEquals(chain.get(1).getSubjectX500Principal(), crl.getIssuerX500Principal());
        var entry = crl.getRevokedCertificate(chain.getFirst());
        assertNotNull(entry);
        assertEquals(CRLReason.KEY_COMPROMISE, entry.getRevocationReason());
        if (SLH_DSA) {
            assertEquals("2.16.840.1.101.3.4.3.31", crl.getSigAlgOID());
            writePem("revoked.pem", new X509CRLHolder(response.body()));
            var result = verifySlhWithOpenSsl(true);
            assertTrue(result.exit() != 0 && result.output().contains("certificate revoked"), result.output());
        } else {
            var rejected = assertThrows(CertPathValidatorException.class, () -> validateChain(crl));
            assertEquals(CertPathValidatorException.BasicReason.REVOKED, rejected.getReason());
        }
    }

    private void writePem(String name, Object artifact) throws Exception {
        try (var writer = new JcaPEMWriter(Files.newBufferedWriter(work.resolve(name)))) {
            writer.writeObject(artifact);
        }
    }

    private Verification verifySlhWithOpenSsl(boolean revoked) throws Exception {
        var command = new java.util.ArrayList<>(List.of("openssl", "verify", "-check_ss_sig",
                "-CAfile", "root.pem", "-untrusted", "issuer.pem"));
        if (revoked) command.addAll(List.of("-crl_check", "-CRLfile", "revoked.pem"));
        command.add("leaf.pem");
        var log = work.resolve("openssl-verify.log");
        var proc = new ProcessBuilder(command).directory(work.toFile()).redirectErrorStream(true)
                .redirectOutput(log.toFile()).start();
        if (!proc.waitFor(15, TimeUnit.SECONDS)) {
            proc.destroyForcibly();
            throw new AssertionError("OpenSSL verification timed out");
        }
        return new Verification(proc.exitValue(), Files.readString(log));
    }

    private record Verification(int exit, String output) {}

    private void validateChain(X509CRL crl) throws Exception {
        var factory = CertificateFactory.getInstance("X.509");
        var validator = CertPathValidator.getInstance("PKIX");
        var parameters = new PKIXParameters(Set.of(new TrustAnchor(chain.get(2), null)));
        parameters.setRevocationEnabled(crl != null);
        if (crl != null) {
            var checker = (PKIXRevocationChecker) validator.getRevocationChecker();
            checker.setOptions(Set.of(PKIXRevocationChecker.Option.PREFER_CRLS,
                    PKIXRevocationChecker.Option.NO_FALLBACK, PKIXRevocationChecker.Option.ONLY_END_ENTITY));
            parameters.addCertPathChecker(checker);
            parameters.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(List.of(crl))));
        }
        validator.validate(factory.generateCertPath(chain.subList(0, 2)), parameters);
    }

    @When("an unauthenticated client requests issuance or revocation")
    public void unauthenticated() throws Exception {
        enroll();
        sendForbiddenRequests(null);
    }

    @Then("authentication is required and no certificate or revocation state changes")
    public void authenticationRequired() throws Exception {
        assertRefused(401);
    }

    @When("an authenticated client without operator authority requests issuance or revocation")
    public void readerRequests() throws Exception {
        sendForbiddenRequests(READER);
    }

    @Then("access is denied and no certificate or revocation state changes")
    public void accessDenied() throws Exception {
        assertRefused(403);
    }

    private void sendForbiddenRequests(String actor) throws Exception {
        beforeRefusal = state();
        refused = List.of(post(ENROLL, PKCS10, csr, actor), post(revokePath, "application/json", REVOKE, actor));
    }

    private void assertRefused(int expected) throws Exception {
        assertEquals(List.of(expected, expected), refused.stream().map(HttpResponse::statusCode).toList());
        assertEquals(beforeRefusal, state());
    }

    private State state() throws Exception {
        String sql = """
                SELECT (SELECT count(*) FROM private_certificate),
                       (SELECT count(*) FROM private_revocation),
                       (SELECT group_concat(serial) FROM private_certificate),
                       (SELECT coalesce(max(last_reserved), 0) FROM certificate_serial_sequence),
                       (SELECT count(*) FROM private_authority)
                """;
        try (var db = DriverManager.getConnection("jdbc:sqlite:" + state.resolve("pki-state.sqlite").toUri() + "?mode=ro");
                var query = db.createStatement(); var row = query.executeQuery(sql)) {
            assertTrue(row.next());
            return new State(row.getInt(1), row.getInt(2), row.getString(3), row.getLong(4), row.getInt(5));
        }
    }

    private HttpResponse<byte[]> get(String path, String actor) throws Exception {
        return client.send(request(path, actor).GET().build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private HttpResponse<byte[]> post(String path, String type, byte[] body, String actor) throws Exception {
        return client.send(request(path, actor).header("Content-Type", type).header("Accept", HAL_JSON)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private HttpRequest.Builder request(String path, String actor) {
        assertTrue(path.startsWith("/api/staging/v1/") || path.equals("/actuator/health"), path);
        var request = HttpRequest.newBuilder(base.resolve(path)).timeout(REQUEST_TIMEOUT);
        if (actor != null) request.header("Authorization", "Basic "
                + Base64.getEncoder().encodeToString(actor.getBytes(StandardCharsets.UTF_8)));
        return request;
    }

    private String checked(String logName, String... command) throws Exception {
        Path log = work.resolve(logName + ".log");
        Process process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile()).start();
        if (!process.waitFor(40, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError("Command timed out: " + command[0] + ". Log: " + log);
        }
        String output = Files.readString(log);
        assertEquals(0, process.exitValue(), output);
        return output;
    }

    @After("@staging-restart or @staging-authorization or @software-custody-runtime or @web")
    public void stop() throws Exception {
        if (work == null) return;
        var stop = new ProcessBuilder("podman", "stop", "-t", "2", container)
                .redirectErrorStream(true).redirectOutput(work.resolve("container-stop.log").toFile()).start();
        if (!stop.waitFor(10, TimeUnit.SECONDS)) stop.destroyForcibly();
        if (client != null) client.close();
    }

    private record State(int certificates, int revocations, String certificateSerials,
            long reservedSerial, int authorities) {}
}
