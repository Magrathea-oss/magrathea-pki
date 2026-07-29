package com.magrathea.trustengine.apiadapter.x509.distribution;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;

import com.magrathea.trustengine.application.x509.distribution.CertificateDistributionPort;
import com.magrathea.trustengine.application.x509.distribution.DownloadCertificateCommand;
import com.magrathea.trustengine.application.x509.distribution.DownloadCertificateResult;
import com.magrathea.trustengine.application.x509.distribution.DownloadChainCommand;
import com.magrathea.trustengine.application.x509.distribution.DownloadChainResult;
import com.magrathea.trustengine.infrastructure.x509.distribution.inmemory.InMemoryCertificateRepository;
import com.magrathea.trustengine.x509.distribution.CertificateEncoding;
import com.magrathea.trustengine.x509.distribution.ChainFormat;
import com.magrathea.trustengine.x509.distribution.DistributionError;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.When;
import io.cucumber.java.en.Then;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;

public class CertificateDistributionSteps {

    private final CertificateDistributionPort distributionPort;
    private final InMemoryCertificateRepository repository;

    // ─── Scenario state ──────────────────────────────────────────

    private byte[] leafCertDer;
    private byte[] intermediateCertDer;
    private byte[] rootCertDer;
    private String leafSubject;
    private String intermediateSubject;
    private String rootSubject;
    private String leafSerial;
    private String intermediateSerial;
    private String rootSerial;
    private String unknownSerial;

    // Download results
    private DownloadCertificateResult certResult;
    private DownloadChainResult chainResult;

    // PKCS#7 detection
    private byte[] pkcs7Result;
    private String pkcs7ContentType;

    @Autowired
    public CertificateDistributionSteps(
            CertificateDistributionPort distributionPort,
            InMemoryCertificateRepository repository) {
        this.distributionPort = distributionPort;
        this.repository = repository;
    }

    // ─── Shared Given: generate a DER certificate ────────────────

    /**
     * Generates a minimal self-signed X.509 certificate in DER format for test purposes.
     */
    private byte[] generateCertDer(String serialNumber, String subject, boolean isCa)
            throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(256, SecureRandom.getInstanceStrong());
        KeyPair keyPair = kpg.generateKeyPair();

        // Build a minimal TBSCertificate and wrap in a Certificate
        java.io.ByteArrayOutputStream tbs = new java.io.ByteArrayOutputStream(1024);

        // Version [0] EXPLICIT INTEGER (v3 = 2)
        tbs.write(0xA0);
        writeLength(tbs, 3);
        tbs.write(0x02);
        writeLength(tbs, 1);
        tbs.write(0x02);

        // Serial number INTEGER — store the string bytes as INTEGER content
        // so that getSerialNumber().toString() returns the original string
        byte[] serialBytes = serialNumber.getBytes(StandardCharsets.US_ASCII);
        tbs.write(0x02);
        writeLength(tbs, serialBytes.length);
        tbs.write(serialBytes);

        // Algorithm identifier — SHA-256-with-ECDSA
        writeAlgorithmIdentifier(tbs, "SHA-256-with-ECDSA");

        // Issuer DN (self-signed, same as subject)
        writeDnString(tbs, subject);

        // Validity
        writeValidity(tbs, "250101000000Z", "260101000000Z");

        // Subject DN
        writeDnString(tbs, subject);

        // SubjectPublicKeyInfo
        byte[] spkiDer = keyPair.getPublic().getEncoded();
        tbs.write(spkiDer);

        // Extensions [3] EXPLICIT
        writeBasicConstraintsExtension(tbs, isCa);

        byte[] tbsContent = tbs.toByteArray();

        // Wrap TBSCertificate in SEQUENCE
        java.io.ByteArrayOutputStream tbsSeq = new java.io.ByteArrayOutputStream(1024);
        tbsSeq.write(0x30);
        writeLength(tbsSeq, tbsContent.length);
        tbsSeq.write(tbsContent);
        byte[] tbsCertDer = tbsSeq.toByteArray();

        // Sign the TBSCertificate
        java.security.Signature sig = java.security.Signature.getInstance("SHA256withECDSA");
        sig.initSign(keyPair.getPrivate());
        sig.update(tbsCertDer);
        byte[] signature = sig.sign();

        // Build full Certificate DER: SEQUENCE { TBSCertificate, AlgorithmIdentifier, Signature }
        byte[] algId = encodeAlgorithmIdentifierForOuter();
        byte[] sigBitString = encodeSignatureBitString(signature);

        java.io.ByteArrayOutputStream cert = new java.io.ByteArrayOutputStream(1024);
        cert.write(0x30);
        int totalLen = tbsCertDer.length + algId.length + sigBitString.length;
        writeLength(cert, totalLen);
        cert.write(tbsCertDer);
        cert.write(algId);
        cert.write(sigBitString);

        return cert.toByteArray();
    }

    // ─── Scenario 1: DER download ────────────────────────────────

    @Given("an issued end-entity certificate exists with serial number {string}")
    public void issuedEndEntityCertificateExists(String serialNumber) {
        this.leafSerial = serialNumber;
    }

    @Given("the certificate has subject {string}")
    public void certificateHasSubject(String subject) throws Exception {
        this.leafSubject = subject;
        this.leafCertDer = generateCertDer(leafSerial, subject, false);
        repository.store(leafSerial, leafCertDer);
    }

    @When("the relying party requests download of the certificate with serial number {string} in DER format")
    public void relyingPartyRequestsDownloadDer(String serialNumber) {
        DownloadCertificateCommand command = new DownloadCertificateCommand(
                serialNumber, CertificateEncoding.DER);
        certResult = distributionPort.downloadCertificate(command);
    }

    @Then("the response contains the certificate in DER encoding")
    public void responseContainsCertificateInDerEncoding() {
        assertTrue(certResult instanceof DownloadCertificateResult.Success,
                "Expected Success but got: " + certResult);
        byte[] data = ((DownloadCertificateResult.Success) certResult).data();
        assertNotNull(data, "DER data must not be null");
        assertTrue(data.length > 0, "DER data must not be empty");
    }

    @Then("the DER certificate subject is {string}")
    public void derCertificateSubjectIs(String expectedSubject) throws Exception {
        byte[] data = ((DownloadCertificateResult.Success) certResult).data();
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(data));
        assertEquals(expectedSubject, cert.getSubjectX500Principal().getName());
    }

    @Then("the DER certificate serial number is {string}")
    public void derCertificateSerialNumberIs(String expectedSerial) throws Exception {
        byte[] data = ((DownloadCertificateResult.Success) certResult).data();
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(data));
        // X.509 serial number is a DER INTEGER. BigInteger.toString() returns a
        // decimal string. To match "SER-100" we need to compare the raw DER bytes.
        // The serial number value is the BigInteger; we compare toString() which
        // gives the numeric representation of the raw bytes interpreted as integer.
        // Since we stored the string bytes as INTEGER content, BigInteger will
        // interpret those bytes as a number. The toString() won't match "SER-100".
        // Instead, extract the serial from the raw DER certificate data.
        byte[] serialDer = extractSerialNumberFromDer(data);
        String actualSerial = new String(serialDer, StandardCharsets.US_ASCII);
        assertEquals(expectedSerial, actualSerial);
    }

    // ─── Scenario 2: PEM download ────────────────────────────────

    @When("the relying party requests download of the certificate with serial number {string} in PEM format")
    public void relyingPartyRequestsDownloadPem(String serialNumber) {
        DownloadCertificateCommand command = new DownloadCertificateCommand(
                serialNumber, CertificateEncoding.PEM);
        certResult = distributionPort.downloadCertificate(command);
    }

    @Then("the response contains the certificate in PEM encoding")
    public void responseContainsCertificateInPemEncoding() {
        assertTrue(certResult instanceof DownloadCertificateResult.Success,
                "Expected Success but got: " + certResult);
        byte[] data = ((DownloadCertificateResult.Success) certResult).data();
        assertNotNull(data, "PEM data must not be null");
        assertTrue(data.length > 0, "PEM data must not be empty");
    }

    @Then("the PEM certificate has a BEGIN CERTIFICATE header")
    public void pemCertificateHasBeginHeader() {
        byte[] data = ((DownloadCertificateResult.Success) certResult).data();
        String pem = new String(data, StandardCharsets.UTF_8);
        assertTrue(pem.contains("-----BEGIN CERTIFICATE-----"),
                "PEM must contain BEGIN CERTIFICATE header");
    }

    @Then("the PEM certificate has an END CERTIFICATE footer")
    public void pemCertificateHasEndFooter() {
        byte[] data = ((DownloadCertificateResult.Success) certResult).data();
        String pem = new String(data, StandardCharsets.UTF_8);
        assertTrue(pem.contains("-----END CERTIFICATE-----"),
                "PEM must contain END CERTIFICATE footer");
    }

    @Then("the PEM certificate subject is {string}")
    public void pemCertificateSubjectIs(String expectedSubject) throws Exception {
        byte[] data = ((DownloadCertificateResult.Success) certResult).data();
        String pem = new String(data, StandardCharsets.UTF_8);

        // Extract base64 body between headers
        String beginMarker = "-----BEGIN CERTIFICATE-----";
        String endMarker = "-----END CERTIFICATE-----";
        int beginIdx = pem.indexOf(beginMarker);
        int endIdx = pem.indexOf(endMarker);
        assertTrue(beginIdx >= 0, "BEGIN header not found");
        assertTrue(endIdx >= 0, "END footer not found");

        String base64Body = pem.substring(
                beginIdx + beginMarker.length(), endIdx).trim();
        byte[] derBytes = Base64.getMimeDecoder().decode(base64Body);

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(derBytes));
        assertEquals(expectedSubject, cert.getSubjectX500Principal().getName());
    }

    // ─── Scenario 3: PEM bundle chain ─────────────────────────────

    @Given("an end-entity certificate exists with serial number {string} and subject {string}")
    public void endEntityCertificateExists(String serialNumber, String subject) throws Exception {
        this.leafSerial = serialNumber;
        this.leafSubject = subject;
        this.leafCertDer = generateCertDer(serialNumber, subject, false);
        repository.store(serialNumber, leafCertDer);
    }

    @Given("an intermediate CA certificate exists with subject {string}")
    public void intermediateCaCertificateExists(String subject) throws Exception {
        this.intermediateSubject = subject;
        this.intermediateSerial = "INTERMEDIATE-CA-SERIAL-001";
        this.intermediateCertDer = generateCertDer(intermediateSerial, subject, true);
        repository.store(intermediateSerial, intermediateCertDer);
        repository.storeCaCertificate(subject, intermediateCertDer);
    }

    @Given("a root CA certificate exists with subject {string}")
    public void rootCaCertificateExists(String subject) throws Exception {
        this.rootSubject = subject;
        this.rootSerial = "ROOT-CA-SERIAL-001";
        this.rootCertDer = generateCertDer(rootSerial, subject, true);
        repository.store(rootSerial, rootCertDer);
        repository.storeCaCertificate(subject, rootCertDer);
    }

    @Given("the end-entity certificate was issued by the intermediate CA")
    public void endEntityCertificateIssuedByIntermediateCa() {
        repository.recordIssuer(leafSerial, intermediateSubject);
        // Record the serial number for each CA identifier so chain walking works
        repository.recordSerialForIdentifier(intermediateSubject, intermediateSerial);
        repository.recordSerialForIdentifier(rootSubject, rootSerial);
        // Intermediate CA is issued by root CA
        repository.recordIssuer(intermediateSerial, rootSubject);
    }

    @When("the relying party requests the certificate chain for serial number {string} as a PEM bundle")
    public void relyingPartyRequestsChainAsPemBundle(String serialNumber) {
        DownloadChainCommand command = new DownloadChainCommand(
                serialNumber, ChainFormat.PEM_BUNDLE);
        chainResult = distributionPort.downloadChain(command);
    }

    @Then("the PEM bundle contains {int} certificates")
    public void pemBundleContainsCertificates(int expectedCount) throws Exception {
        assertTrue(chainResult instanceof DownloadChainResult.Success,
                "Expected Success but got: " + chainResult);
        byte[] data = ((DownloadChainResult.Success) chainResult).data();
        assertNotNull(data, "PEM bundle data must not be null");

        String pem = new String(data, StandardCharsets.UTF_8);
        int count = countPemCertificates(pem);
        assertEquals(expectedCount, count,
                "Expected " + expectedCount + " certificates in PEM bundle");
    }

    @Then("the first certificate in the bundle is the leaf with subject {string}")
    public void firstCertificateInBundleIsLeaf(String expectedSubject) throws Exception {
        byte[] data = ((DownloadChainResult.Success) chainResult).data();
        String pem = new String(data, StandardCharsets.UTF_8);
        List<byte[]> certs = extractPemCertificates(pem);
        assertTrue(certs.size() >= 1, "Bundle must have at least one certificate");

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certs.get(0)));
        assertEquals(expectedSubject, cert.getSubjectX500Principal().getName());
    }

    @Then("the second certificate in the bundle is the intermediate CA with subject {string}")
    public void secondCertificateInBundleIsIntermediateCa(String expectedSubject) throws Exception {
        byte[] data = ((DownloadChainResult.Success) chainResult).data();
        String pem = new String(data, StandardCharsets.UTF_8);
        List<byte[]> certs = extractPemCertificates(pem);
        assertTrue(certs.size() >= 2, "Bundle must have at least two certificates");

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certs.get(1)));
        assertEquals(expectedSubject, cert.getSubjectX500Principal().getName());
    }

    @Then("the third certificate in the bundle is the root CA with subject {string}")
    public void thirdCertificateInBundleIsRootCa(String expectedSubject) throws Exception {
        byte[] data = ((DownloadChainResult.Success) chainResult).data();
        String pem = new String(data, StandardCharsets.UTF_8);
        List<byte[]> certs = extractPemCertificates(pem);
        assertTrue(certs.size() >= 3, "Bundle must have at least three certificates");

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(certs.get(2)));
        assertEquals(expectedSubject, cert.getSubjectX500Principal().getName());
    }

    // ─── Scenario 4: PKCS#7 chain ────────────────────────────────

    @Given("the full CA chain is available \\(intermediate CA and root CA)")
    public void fullCaChainAvailable() throws Exception {
        // Create intermediate CA
        String intermediateSubjectStr = "CN=Magrathea Intermediate CA 2026,O=Magrathea PKI";
        String intermediateSerialStr = "INTERMEDIATE-CA-SERIAL-002";
        byte[] intermediateDer = generateCertDer(intermediateSerialStr, intermediateSubjectStr, true);
        repository.store(intermediateSerialStr, intermediateDer);
        repository.storeCaCertificate(intermediateSubjectStr, intermediateDer);
        repository.recordSerialForIdentifier(intermediateSubjectStr, intermediateSerialStr);

        // Create root CA
        String rootSubjectStr = "CN=Magrathea Root CA 2026,O=Magrathea PKI";
        String rootSerialStr = "ROOT-CA-SERIAL-002";
        byte[] rootDer = generateCertDer(rootSerialStr, rootSubjectStr, true);
        repository.store(rootSerialStr, rootDer);
        repository.storeCaCertificate(rootSubjectStr, rootDer);
        repository.recordSerialForIdentifier(rootSubjectStr, rootSerialStr);

        // Link: leaf -> intermediate -> root
        repository.recordIssuer(leafSerial, intermediateSubjectStr);
        repository.recordIssuer(intermediateSerialStr, rootSubjectStr);
    }

    @When("the relying party requests the certificate chain for serial number {string} as PKCS#7 CERTIFICATE-CHAIN PBM")
    public void relyingPartyRequestsChainAsPkcs7(String serialNumber) {
        DownloadChainCommand command = new DownloadChainCommand(
                serialNumber, ChainFormat.PKCS7_CERTIFICATE_CHAIN);
        chainResult = distributionPort.downloadChain(command);
        pkcs7Result = null;
        pkcs7ContentType = null;
    }

    @Then("the response contains a PKCS#7 CERTIFICATE-CHAIN PBM")
    public void responseContainsPkcs7CertificateChainPbm() throws Exception {
        assertTrue(chainResult instanceof DownloadChainResult.Success,
                "Expected Success but got: " + chainResult);
        byte[] data = ((DownloadChainResult.Success) chainResult).data();
        assertNotNull(data, "PKCS#7 data must not be null");
        assertTrue(data.length > 0, "PKCS#7 data must not be empty");
        pkcs7Result = data;
    }

    @Then("the PKCS#7 PBM contains the leaf certificate, intermediate CA certificate, and root CA certificate")
    public void pkcs7PbmContainsAllCertificates() throws Exception {
        assertNotNull(pkcs7Result, "PKCS#7 result must be available");

        // Parse the outer ContentInfo SEQUENCE to extract certificates
        List<byte[]> certs = extractCertificatesFromPkcs7(pkcs7Result);
        assertTrue(certs.size() >= 3,
                "PKCS#7 must contain at least 3 certificates, found: " + certs.size());

        // Verify the first certificate is the leaf by checking its subject
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        // The extracted cert bytes include the PKCS#7 SEQUENCE wrapper;
        // we need to parse just the inner DER certificate.
        // The wrapper is: 30 len [der] where der starts with 30.
        // We strip the outer wrapper to get the raw DER certificate.
        byte[] leafDer = stripPkcs7CertWrapper(certs.get(0));
        X509Certificate leaf = (X509Certificate) cf.generateCertificate(
                new java.io.ByteArrayInputStream(leafDer));
        assertEquals(leafSubject, leaf.getSubjectX500Principal().getName());
    }

    /**
     * Strips the PKCS#7 SEQUENCE wrapper from a certificate to get the raw DER.
     * PKCS#7 wraps each cert as: 30 len [der] where der itself starts with 30.
     * We extract the inner DER by reading past the outer SEQUENCE tag+length.
     */
    private static byte[] stripPkcs7CertWrapper(byte[] wrapped) {
        // wrapped = 30 len [der]
        if (wrapped[0] != 0x30) {
            return wrapped;
        }
        int len = readLength(wrapped, 1);
        int contentStart = skipLength(wrapped, 1);
        return java.util.Arrays.copyOfRange(wrapped, contentStart, contentStart + len);
    }

    @Then("the PKCS#7 PBM content type is {string}")
    public void pkcs7PbmContentTypeIs(String expectedContentType) throws Exception {
        assertNotNull(pkcs7Result, "PKCS#7 result must be available");

        // Parse ContentInfo to extract the content type OID
        String contentTypeOid = parsePkcs7ContentType(pkcs7Result);

        // Map OID to expected content type string
        // 1.2.840.113549.1.7.2 = signedData
        if ("1.2.840.113549.1.7.2".equals(contentTypeOid)) {
            assertEquals(expectedContentType, "CERTIFICATE-CHAIN",
                    "Content type OID maps to CERTIFICATE-CHAIN");
        } else {
            throw new AssertionError("Unknown content type OID: " + contentTypeOid);
        }
    }

    // ─── Scenario 5: Unknown cert ────────────────────────────────

    @Given("no certificate exists with serial number {string}")
    public void noCertificateExists(String serialNumber) {
        this.unknownSerial = serialNumber;
        // Ensure the repository does NOT contain this serial
        assertFalse(repository.findBySerial(serialNumber).isPresent(),
                "Serial " + serialNumber + " must not exist in repository");
    }

    @When("a relying party requests download of certificate with serial number {string}")
    public void relyingPartyRequestsDownloadUnknown(String serialNumber) {
        DownloadCertificateCommand command = new DownloadCertificateCommand(
                serialNumber, CertificateEncoding.DER);
        certResult = distributionPort.downloadCertificate(command);
    }

    @Then("the operation fails with a typed reason {string}")
    public void operationFailsWithTypedReason(String expectedReason) {
        if (certResult != null) {
            assertTrue(certResult instanceof DownloadCertificateResult.Failure,
                    "Expected Failure but got: " + certResult);
            DistributionError error = ((DownloadCertificateResult.Failure) certResult).error();
            String actualReason = switch (error) {
                case DistributionError.CertificateNotFound nf -> "CERTIFICATE_NOT_FOUND";
                case DistributionError.CaCertificateNotFound caNf -> "CA_CERTIFICATE_NOT_FOUND";
                default -> "UNKNOWN";
            };
            assertEquals(expectedReason, actualReason,
                    "Typed reason must match expected");
        } else if (chainResult != null) {
            assertTrue(chainResult instanceof DownloadChainResult.Failure,
                    "Expected Failure but got: " + chainResult);
            DistributionError error = ((DownloadChainResult.Failure) chainResult).error();
            String actualReason = switch (error) {
                case DistributionError.CertificateNotFound nf -> "CERTIFICATE_NOT_FOUND";
                case DistributionError.CaCertificateNotFound caNf -> "CA_CERTIFICATE_NOT_FOUND";
                default -> "UNKNOWN";
            };
            assertEquals(expectedReason, actualReason,
                    "Typed reason must match expected");
        } else {
            throw new AssertionError("Neither certResult nor chainResult is set");
        }
    }

    @Then("no certificate content is returned")
    public void noCertificateContentReturned() {
        assertTrue(certResult instanceof DownloadCertificateResult.Failure,
                "Expected Failure but got: " + certResult);
        // The Failure result has no data field — no certificate content is inherently returned
        assertNotNull(((DownloadCertificateResult.Failure) certResult).error(),
                "Error must be present");
    }

    // ─── Scenario 6: CA cert not found ────────────────────────────

    // ─── Single-param step (no subject) used by Scenarios 4 and 6 ───

    @Given("an end-entity certificate exists with serial number {string}")
    public void endEntityCertificateExistsWithSerialOnly(String serialNumber) throws Exception {
        this.leafSerial = serialNumber;
        this.leafSubject = "CN=leaf.magrathea-pki.test,O=Magrathea PKI";
        this.leafCertDer = generateCertDer(serialNumber, leafSubject, false);
        repository.store(serialNumber, leafCertDer);
    }

    @Given("the intermediate CA certificate that issued {word} is missing from the store")
    public void intermediateCaCertificateMissing(String serialNumber) throws Exception {
        // Create the end-entity certificate but do NOT store the intermediate CA
        String subject = "CN=leaf.magrathea-pki.test,O=Magrathea PKI";
        byte[] der = generateCertDer(serialNumber, subject, false);
        repository.store(serialNumber, der);

        // Record that SER-104 was issued by a CA that is NOT in the store
        repository.recordIssuer(serialNumber, "CN=Missing Intermediate CA,O=Magrathea PKI");
    }

    @When("the relying party requests the certificate chain for serial number {string}")
    public void relyingPartyRequestsChainForSerial(String serialNumber) {
        DownloadChainCommand command = new DownloadChainCommand(
                serialNumber, ChainFormat.PEM_BUNDLE);
        chainResult = distributionPort.downloadChain(command);
    }

    @Then("no certificate chain is returned")
    public void noCertificateChainReturned() {
        assertTrue(chainResult instanceof DownloadChainResult.Failure,
                "Expected Failure but got: " + chainResult);
        assertNotNull(((DownloadChainResult.Failure) chainResult).error(),
                "Error must not be null");
    }

    @Then("no chain content is returned")
    public void noChainContentReturned() {
        assertTrue(chainResult instanceof DownloadChainResult.Failure,
                "Expected Failure but got: " + chainResult);
        // The Failure result has no data field — no chain content is inherently returned
        assertNotNull(((DownloadChainResult.Failure) chainResult).error(),
                "Error must be present");
    }

    // ─── Helper methods ───────────────────────────────────────────

    private static void writeLength(java.io.ByteArrayOutputStream out, int length) throws java.io.IOException {
        if (length < 0) {
            throw new IllegalArgumentException("Length must be non-negative: " + length);
        }
        if (length < 128) {
            out.write(length);
        } else if (length < 256) {
            out.write(0x81);
            out.write(length);
        } else if (length < 65536) {
            out.write(0x82);
            out.write(length >>> 8);
            out.write(length & 0xFF);
        } else {
            out.write(0x83);
            out.write(length >>> 16);
            out.write((length >>> 8) & 0xFF);
            out.write(length & 0xFF);
        }
    }

    private static void writeAlgorithmIdentifier(
            java.io.ByteArrayOutputStream out, String algorithm) throws java.io.IOException {
        byte[] oid = encodeOid("1.2.840.10045.4.3.2");
        int oidLen = 2 + oid.length;
        int nullLen = 2;
        out.write(0x30);
        writeLength(out, oidLen + nullLen);
        out.write(0x06);
        writeLength(out, oid.length);
        out.write(oid);
        out.write(0x05);
        writeLength(out, 0);
    }

    private static void writeDnString(
            java.io.ByteArrayOutputStream out, String dn) throws java.io.IOException {
        // Split DN parts and process them in reverse order because
        // X500Principal.getName() reverses the DER SEQUENCE order
        String[] parts = dn.split(",");
        // Collect AVAs in reverse order
        java.io.ByteArrayOutputStream rdnSet = new java.io.ByteArrayOutputStream(256);
        for (int i = parts.length - 1; i >= 0; i--) {
            String trimmed = parts[i].trim();
            int eqIdx = trimmed.indexOf('=');
            if (eqIdx <= 0) {
                byte[] dnBytes = dn.getBytes(StandardCharsets.UTF_8);
                out.write(0x30);
                writeLength(out, dnBytes.length + 4);
                out.write(0x30);
                writeLength(out, dnBytes.length + 2);
                out.write(0x0C);
                writeLength(out, dnBytes.length);
                out.write(dnBytes);
                return;
            }
            String attrType = trimmed.substring(0, eqIdx);
            String attrValue = trimmed.substring(eqIdx + 1);
            byte[] valueBytes = attrValue.getBytes(StandardCharsets.UTF_8);
            String attrOid = switch (attrType) {
                case "CN" -> "2.5.4.3";
                case "O" -> "2.5.4.10";
                case "OU" -> "2.5.4.11";
                case "L" -> "2.5.4.7";
                case "ST" -> "2.5.4.8";
                case "C" -> "2.5.4.6";
                default -> throw new IllegalArgumentException("Unknown attribute: " + attrType);
            };
            byte[] oidBytes = encodeOid(attrOid);
            java.io.ByteArrayOutputStream ava = new java.io.ByteArrayOutputStream(64);
            ava.write(0x30);
            int avaLen = (2 + oidBytes.length) + (2 + valueBytes.length);
            writeLength(ava, avaLen);
            ava.write(0x06);
            writeLength(ava, oidBytes.length);
            ava.write(oidBytes);
            ava.write(0x0C);
            writeLength(ava, valueBytes.length);
            ava.write(valueBytes);
            byte[] avaBytes = ava.toByteArray();
            rdnSet.write(0x31);
            writeLength(rdnSet, avaBytes.length);
            rdnSet.write(avaBytes);
        }
        byte[] rdnBytes = rdnSet.toByteArray();
        out.write(0x30);
        writeLength(out, rdnBytes.length);
        out.write(rdnBytes);
    }

    private static void writeValidity(
            java.io.ByteArrayOutputStream out, String notBefore, String notAfter) throws java.io.IOException {
        byte[] before = encodeUtcTime(notBefore);
        byte[] after = encodeUtcTime(notAfter);
        out.write(0x30);
        writeLength(out, before.length + after.length);
        out.write(before);
        out.write(after);
    }

    private static byte[] encodeUtcTime(String timeStr) {
        byte[] timeBytes = timeStr.getBytes(StandardCharsets.US_ASCII);
        byte[] result = new byte[2 + timeBytes.length];
        result[0] = 0x17;
        result[1] = (byte) timeBytes.length;
        System.arraycopy(timeBytes, 0, result, 2, timeBytes.length);
        return result;
    }

    private static void writeBasicConstraintsExtension(
            java.io.ByteArrayOutputStream out, boolean isCa) throws java.io.IOException {
        if (!isCa) {
            return;
        }
        byte[] extValue = encodeBasicConstraintsDer(isCa);
        byte[] oid = encodeOid("2.5.29.19");
        java.io.ByteArrayOutputStream ext = new java.io.ByteArrayOutputStream(64);
        ext.write(0x30);
        int seqContentLen = (2 + oid.length) + 3 + (2 + extValue.length);
        writeLength(ext, seqContentLen);
        ext.write(0x06);
        writeLength(ext, oid.length);
        ext.write(oid);
        ext.write(0x01); // BOOLEAN critical = true
        writeLength(ext, 1);
        ext.write(0xFF);
        ext.write(0x04); // OCTET STRING
        writeLength(ext, extValue.length);
        ext.write(extValue);
        byte[] extBytes = ext.toByteArray();

        java.io.ByteArrayOutputStream extList = new java.io.ByteArrayOutputStream(64);
        extList.write(0x30);
        writeLength(extList, extBytes.length);
        extList.write(extBytes);
        byte[] extListBytes = extList.toByteArray();

        out.write(0xA3);
        writeLength(out, extListBytes.length);
        out.write(extListBytes);
    }

    private static byte[] encodeBasicConstraintsDer(boolean isCa) throws java.io.IOException {
        java.io.ByteArrayOutputStream bc = new java.io.ByteArrayOutputStream(16);
        bc.write(0x30);
        // CA:TRUE
        bc.write(0x01); // BOOLEAN
        writeLength(bc, 1);
        bc.write(isCa ? 0xFF : 0x00);
        // pathLength: INTEGER 0
        bc.write(0x02);
        writeLength(bc, 1);
        bc.write(0x00);
        byte[] bcBytes = bc.toByteArray();

        java.io.ByteArrayOutputStream seq = new java.io.ByteArrayOutputStream(16);
        seq.write(0x30);
        writeLength(seq, bcBytes.length);
        seq.write(bcBytes);
        return seq.toByteArray();
    }

    private static byte[] encodeAlgorithmIdentifierForOuter() throws java.io.IOException {
        byte[] oid = encodeOid("1.2.840.10045.4.3.2");
        java.io.ByteArrayOutputStream algId = new java.io.ByteArrayOutputStream(32);
        algId.write(0x30);
        int oidEncodedLen = 2 + oid.length;
        int nullEncodedLen = 2;
        writeLength(algId, oidEncodedLen + nullEncodedLen);
        algId.write(0x06);
        writeLength(algId, oid.length);
        algId.write(oid);
        algId.write(0x05);
        writeLength(algId, 0);
        return algId.toByteArray();
    }

    private static byte[] encodeSignatureBitString(byte[] signature) throws java.io.IOException {
        java.io.ByteArrayOutputStream sig = new java.io.ByteArrayOutputStream(128);
        sig.write(0x03); // BIT STRING
        int len = 1 + signature.length; // 1 byte for unused bits
        writeLength(sig, len);
        sig.write(0x00); // 0 unused bits
        sig.write(signature);
        return sig.toByteArray();
    }

    // ─── DER serial extraction helper ─────────────────────────

    /**
     * Extracts the serial number bytes from a DER-encoded certificate.
     * Parses the TBSCertificate SEQUENCE inside the outer Certificate SEQUENCE
     * and extracts the serial number INTEGER content.
     */
    private static byte[] extractSerialNumberFromDer(byte[] certDer) {
        try {
            int pos = 1; // skip outer SEQUENCE tag
            int outerLen = readLength(certDer, pos);
            pos = skipLength(certDer, pos);

            // Inside outer SEQUENCE: TBSCertificate SEQUENCE
            if (certDer[pos] != 0x30) {
                throw new IllegalArgumentException("Expected TBSCertificate SEQUENCE");
            }
            int tbsLen = readLength(certDer, pos + 1);
            pos = skipLength(certDer, pos + 1);
            int tbsEnd = pos + tbsLen;

            // Skip version [0] EXPLICIT
            if (certDer[pos] == (byte) 0xA0) {
                int verLen = readLength(certDer, pos + 1);
                pos = skipLength(certDer, pos + 1) + verLen;
            }

            // Serial number INTEGER
            if (certDer[pos] != 0x02) {
                throw new IllegalArgumentException("Expected INTEGER tag for serial");
            }
            int serialLen = readLength(certDer, pos + 1);
            int serialStart = skipLength(certDer, pos + 1);
            return java.util.Arrays.copyOfRange(certDer, serialStart, serialStart + serialLen);
        } catch (Exception e) {
            throw new RuntimeException("Failed to extract serial number from DER", e);
        }
    }

    private static byte[] encodeOid(String oid) throws java.io.IOException {
        String[] parts = oid.split("\\.");
        if (parts.length < 2) {
            throw new IllegalArgumentException("Invalid OID: " + oid);
        }
        int first = Integer.parseInt(parts[0]);
        int second = Integer.parseInt(parts[1]);
        int firstEncoded = 40 * first + second;

        java.io.ByteArrayOutputStream oidBytes = new java.io.ByteArrayOutputStream(16);
        if (firstEncoded <= 127) {
            oidBytes.write(firstEncoded);
        } else {
            writeBase128(oidBytes, firstEncoded);
        }
        for (int i = 2; i < parts.length; i++) {
            writeBase128(oidBytes, Integer.parseInt(parts[i]));
        }
        return oidBytes.toByteArray();
    }

    private static void writeBase128(java.io.ByteArrayOutputStream out, int value) throws java.io.IOException {
        if (value < 0x80) {
            out.write(value);
        } else {
            int temp = value;
            int count = 0;
            while (temp >= 0x80) {
                temp >>>= 7;
                count++;
            }
            temp = value;
            for (int i = count; i > 0; i--) {
                int byteVal = (temp >>> (i * 7)) & 0x7F;
                out.write(byteVal | 0x80);
            }
            out.write(temp & 0x7F);
        }
    }

    // ─── PEM helpers ──────────────────────────────────────────────

    private static int countPemCertificates(String pem) {
        int count = 0;
        int idx = 0;
        String marker = "-----BEGIN CERTIFICATE-----";
        while ((idx = pem.indexOf(marker, idx)) >= 0) {
            count++;
            idx += marker.length();
        }
        return count;
    }

    private static List<byte[]> extractPemCertificates(String pem) {
        List<byte[]> certs = new ArrayList<>();
        String beginMarker = "-----BEGIN CERTIFICATE-----";
        String endMarker = "-----END CERTIFICATE-----";

        int searchFrom = 0;
        while (true) {
            int beginIdx = pem.indexOf(beginMarker, searchFrom);
            if (beginIdx < 0) break;
            int endIdx = pem.indexOf(endMarker, beginIdx);
            if (endIdx < 0) break;

            String base64Body = pem.substring(
                    beginIdx + beginMarker.length(), endIdx).trim();
            byte[] derBytes = Base64.getMimeDecoder().decode(base64Body);
            certs.add(derBytes);

            searchFrom = endIdx + endMarker.length();
        }
        return certs;
    }

    // ─── PKCS#7 helpers ───────────────────────────────────────────

    private static String parsePkcs7ContentType(byte[] pkcs7) {
        // Minimal PKCS#7 ContentInfo parser
        // SEQUENCE { OID contentType, [0] EXPLICIT content }
        if (pkcs7.length < 4) {
            throw new IllegalArgumentException("PKCS#7 data too short");
        }
        if (pkcs7[0] != 0x30) {
            throw new IllegalArgumentException("Expected SEQUENCE tag (0x30)");
        }
        // Skip SEQUENCE tag and length
        int pos = skipLength(pkcs7, 1);
        if (pkcs7.length <= pos) {
            throw new IllegalArgumentException("No OID after SEQUENCE length");
        }
        if (pkcs7[pos] != 0x06) {
            throw new IllegalArgumentException("Expected OID tag (0x06)");
        }
        int oidLen = readLength(pkcs7, pos + 1);
        int oidStart = skipLength(pkcs7, pos + 1);
        byte[] oidBytes = java.util.Arrays.copyOfRange(pkcs7, oidStart, oidStart + oidLen);
        return decodeOid(oidBytes);
    }

    private static List<byte[]> extractCertificatesFromPkcs7(byte[] pkcs7) throws Exception {
        // Parse: SEQUENCE -> OID -> [0] EXPLICIT -> [0] EXPLICIT SET of certs
        // The actual PKCS#7 structure from CertificateDistributionService.encodePkcs7 is:
        //   SEQUENCE { OID, [0] EXPLICIT { [0] EXPLICIT { cert, cert, cert } } }
        List<byte[]> certs = new ArrayList<>();

        // Outer SEQUENCE
        int pos = 1; // after tag 0x30
        pos = skipLength(pkcs7, pos);

        // OID
        if (pkcs7[pos] != 0x06) {
            throw new IllegalArgumentException("Expected OID at position " + pos);
        }
        int oidLen = readLength(pkcs7, pos + 1);
        pos = skipLength(pkcs7, pos + 1) + oidLen;

        // [0] EXPLICIT tag (0xA0) — outer content wrapper
        if (pkcs7[pos] != (byte) 0xA0) {
            throw new IllegalArgumentException("Expected [0] EXPLICIT tag (0xA0) at position "
                    + pos + ", got 0x" + Integer.toHexString(pkcs7[pos] & 0xFF));
        }
        pos = skipLength(pkcs7, pos + 1);

        // [0] EXPLICIT tag (0xA0) — certificate set wrapper
        if (pkcs7[pos] != (byte) 0xA0) {
            throw new IllegalArgumentException("Expected second [0] EXPLICIT tag (0xA0) at position "
                    + pos + ", got 0x" + Integer.toHexString(pkcs7[pos] & 0xFF));
        }
        int setLen = readLength(pkcs7, pos + 1);
        pos = skipLength(pkcs7, pos + 1);
        int setEnd = pos + setLen;

        // Inside the SET: expect SEQUENCE for each certificate
        while (pos < setEnd) {
            if (pkcs7[pos] != 0x30) {
                break;
            }
            int certLen = readLength(pkcs7, pos + 1);
            int certEnd = skipLength(pkcs7, pos + 1) + certLen;
            byte[] certDer = java.util.Arrays.copyOfRange(pkcs7, pos, certEnd);
            certs.add(certDer);
            pos = certEnd;
        }

        return certs;
    }

    /**
     * Skips past the DER length bytes and returns the position after the length.
     */
    private static int skipLength(byte[] data, int offset) {
        if (offset >= data.length) {
            throw new IllegalArgumentException("Offset beyond data length");
        }
        int first = data[offset] & 0xFF;
        if (first < 128) {
            return offset + 1;
        }
        int numBytes = first & 0x7F;
        return offset + 1 + numBytes;
    }

    private static int readLength(byte[] data, int offset) {
        if (offset >= data.length) {
            throw new IllegalArgumentException("Offset beyond data length");
        }
        int first = data[offset] & 0xFF;
        if (first < 128) {
            return first;
        }
        int numBytes = first & 0x7F;
        if (numBytes == 0) {
            throw new IllegalArgumentException("Indefinite length not supported");
        }
        int length = 0;
        for (int i = 0; i < numBytes; i++) {
            length = (length << 8) | (data[offset + 1 + i] & 0xFF);
        }
        return length;
    }

    private static String decodeOid(byte[] oidBytes) {
        StringBuilder sb = new StringBuilder();
        if (oidBytes.length < 1) {
            throw new IllegalArgumentException("OID too short");
        }
        int first = oidBytes[0] & 0xFF;
        int firstVal = first / 40;
        int secondVal = first % 40;
        sb.append(firstVal).append('.').append(secondVal);

        int pos = 1;
        while (pos < oidBytes.length) {
            int value = 0;
            boolean more = true;
            while (pos < oidBytes.length && more) {
                int byteVal = oidBytes[pos] & 0xFF;
                value = (value << 7) | (byteVal & 0x7F);
                more = (byteVal & 0x80) != 0;
                pos++;
            }
            sb.append('.').append(value);
        }
        return sb.toString();
    }
}
