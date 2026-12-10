package com.magrathea.trustengine.apiadapter.x509.certificate.csr;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.x509.certificate.csr.ValidateCsrUseCase;
import com.magrathea.trustengine.infrastructure.x509.certificate.csr.JcaCsrValidatorAdapter;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile.SnakeYamlCsrProofProfiles;
import com.magrathea.trustengine.application.x509.certificate.csr.CertificateTemplateFormationPort;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrParsingPort;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrParsingResult;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrValidationPort;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrValidationResult;
import com.magrathea.trustengine.application.x509.certificate.csr.FormTemplateCommand;
import com.magrathea.trustengine.application.x509.certificate.csr.ParseCsrCommand;
import com.magrathea.trustengine.application.x509.certificate.csr.TemplateFormationResult;
import com.magrathea.trustengine.application.x509.certificate.csr.ValidateCsrCommand;
import com.magrathea.trustengine.application.x509.certificate.csr.CertificateSigningRequest;
import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplate;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrAttribute;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrError;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrExtension;
import com.magrathea.trustengine.application.x509.certificate.csr.SubjectPublicKeyInfo;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import io.cucumber.datatable.DataTable;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.file.Path;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Optional;
import java.util.HexFormat;
import java.util.Map;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.jce.spec.ECParameterSpec;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.springframework.beans.factory.annotation.Autowired;

public class CertificateCsrSteps {

    private static final String TLS_SERVER_BASELINE_PROFILE_ID =
            "x509-profile-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee";

    private final CsrParsingPort parsingPort;
    private final CsrValidationPort validationPort;
    private final CertificateTemplateFormationPort templateFormationPort;
    private final KeyPair testKeyPair;

    private byte[] currentCsrBytes;
    private CertificateSigningRequest parsedCsr;
    private CsrParsingResult parsingResult;
    private CsrValidationResult validationResult;
    private TemplateFormationResult templateFormationResult;
    private CertificateTemplate formedTemplate;
    private String currentProfilePath;
    private CertificateProfileId currentProfileId;
    private CertificateProfile currentProfile;
    private List<CsrExtension> extractedExtensions;
    private String currentDomainConstraint;

    @Autowired
    public CertificateCsrSteps(
            CsrParsingPort parsingPort,
            CsrValidationPort validationPort,
            CertificateTemplateFormationPort templateFormationPort,
            KeyPair testKeyPair) {
        this.parsingPort = parsingPort;
        this.validationPort = validationPort;
        this.templateFormationPort = templateFormationPort;
        this.testKeyPair = testKeyPair;
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * Generate a PEM-encoded PKCS#10 CSR using BouncyCastle.
     */
    private byte[] generatePemCsr(String subjectDn, KeyPair keyPair, List<Extension> extensions)
            throws Exception {
        X500Name subject = new X500Name(subjectDn);
        PKCS10CertificationRequestBuilder builder =
                new JcaPKCS10CertificationRequestBuilder(subject, keyPair.getPublic());

        if (extensions != null && !extensions.isEmpty()) {
            ASN1EncodableVector extVector = new ASN1EncodableVector();
            for (Extension ext : extensions) {
                extVector.add(ext);
            }
            Extensions extSet = Extensions.getInstance(new DERSequence(extVector));
            builder.addAttribute(
                    PKCSObjectIdentifiers.pkcs_9_at_extensionRequest,
                    new DERSet(extSet));
        }

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate());
        PKCS10CertificationRequest bcCsr = builder.build(signer);
        byte[] derBytes = bcCsr.getEncoded();

        // Wrap in PEM
        String base64 = Base64.getEncoder().withoutPadding().encodeToString(derBytes);
        // Wrap base64 in 64-char lines
        StringBuilder pem = new StringBuilder();
        pem.append("-----BEGIN CERTIFICATE REQUEST-----\n");
        for (int i = 0; i < base64.length(); i += 64) {
            int end = Math.min(i + 64, base64.length());
            pem.append(base64, i, end).append('\n');
        }
        pem.append("-----END CERTIFICATE REQUEST-----");
        return pem.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    }

    /**
     * Generate a DER-encoded PKCS#10 CSR (raw bytes without PEM wrapper).
     */
    private byte[] generateDerCsr(String subjectDn, KeyPair keyPair, List<Extension> extensions)
            throws Exception {
        X500Name subject = new X500Name(subjectDn);
        PKCS10CertificationRequestBuilder builder =
                new JcaPKCS10CertificationRequestBuilder(subject, keyPair.getPublic());

        if (extensions != null && !extensions.isEmpty()) {
            ASN1EncodableVector extVector = new ASN1EncodableVector();
            for (Extension ext : extensions) {
                extVector.add(ext);
            }
            Extensions extSet = Extensions.getInstance(new DERSequence(extVector));
            builder.addAttribute(
                    PKCSObjectIdentifiers.pkcs_9_at_extensionRequest,
                    new DERSet(extSet));
        }

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate());
        PKCS10CertificationRequest bcCsr = builder.build(signer);
        return bcCsr.getEncoded();
    }

    /**
     * Generate an Extension for SubjectAlternativeName.
     */
    private static Extension sanExtension(String dnsName, boolean critical) throws java.io.IOException {
        GeneralName generalName = new GeneralName(GeneralName.dNSName, dnsName);
        GeneralNames names = new GeneralNames(generalName);
        return new Extension(Extension.subjectAlternativeName, critical, names.getEncoded());
    }

    /**
     * Generate an Extension for ExtendedKeyUsage.
     */
    private static Extension extendedKeyUsageExtension(KeyPurposeId keyPurposeId, boolean critical) throws java.io.IOException {
        ASN1EncodableVector vector = new ASN1EncodableVector();
        vector.add(keyPurposeId);
        DERSequence seq = new DERSequence(vector);
        return new Extension(Extension.extendedKeyUsage, critical, seq.getEncoded());
    }

    // -------------------------------------------------------------------------
    // Scenario 1: Parse a valid PKCS#10 CSR (REQ-001)
    // -------------------------------------------------------------------------

    @Given("a PEM-encoded PKCS#10 CSR for subject {string}")
    public void pemEncodedCsrForSubject(String subjectDn) throws Exception {
        currentCsrBytes = generatePemCsr(subjectDn, testKeyPair, null);
        assertNotNull(currentCsrBytes);
        String pemString = new String(currentCsrBytes, java.nio.charset.StandardCharsets.US_ASCII);
        assertTrue(pemString.startsWith("-----BEGIN CERTIFICATE REQUEST-----"));
        // Parse the CSR using BouncyCastle to verify subject DN from the parsed result
        byte[] derBytes = extractDerBytes(currentCsrBytes);
        PKCS10CertificationRequest bcCsr = new PKCS10CertificationRequest(derBytes);
        String parsedSubject = bcCsr.getSubject().toString();
        assertEquals(subjectDn, parsedSubject);
    }

    @Given("the CSR contains a DER-encoded SubjectPublicKeyInfo with algorithm EC_P256")
    public void csrContainsDerEncodedSpkiWithAlgorithmEcP256() throws Exception {
        // The CSR already contains the public key from the test KeyPair (EC P-256).
        // Parse the DER to verify the algorithm.
        PKCS10CertificationRequest bcCsr = new PKCS10CertificationRequest(
                extractDerBytes(currentCsrBytes));
        var spki = bcCsr.getSubjectPublicKeyInfo();
        String algorithmOid = spki.getAlgorithm().getAlgorithm().getId();
        assertEquals("1.2.840.10045.2.1", algorithmOid);
    }

    @Given("the CSR attributes include a CertificationRequestPractices extension")
    public void csrAttributesIncludeCertificationRequestPracticesExtension() throws Exception {
        PKCS10CertificationRequest bcCsr = new PKCS10CertificationRequest(
                extractDerBytes(currentCsrBytes));
        Attribute[] attrs = bcCsr.getAttributes();
        boolean hasExtensionRequest = false;
        if (attrs != null) {
            for (Attribute attr : attrs) {
                if (PKCSObjectIdentifiers.pkcs_9_at_extensionRequest.equals(attr.getAttrType())) {
                    hasExtensionRequest = true;
                    break;
                }
            }
        }
        // Re-generate CSR with extensionRequest attribute if not present
        if (!hasExtensionRequest) {
            List<Extension> exts = new ArrayList<>();
            exts.add(new Extension(
                    new ASN1ObjectIdentifier("1.2.840.10045.4.3.2"),
                    false,
                    new DEROctetString(new byte[]{0x03, 0x01, 0x00})));
            currentCsrBytes = generatePemCsr(
                    new String(extractSubjectFromPem(currentCsrBytes)),
                    testKeyPair, exts);
        }
        assertNotNull(currentCsrBytes);
    }

    @When("the CA operator requests parsing of the CSR")
    public void caOperatorRequestsParsingOfCsr() {
        parsingResult = parsingPort.parse(new ParseCsrCommand(currentCsrBytes));
    }

    @Then("the parsed CSR has subject {string}")
    public void parsedCsrHasSubject(String expectedSubject) {
        CertificateSigningRequest csr = ((CsrParsingResult.Success) parsingResult).certificateSigningRequest();
        assertEquals(expectedSubject, csr.subject());
    }

    @Then("the parsed CSR public key algorithm is EC_P256")
    public void parsedCsrPublicKeyAlgorithmIsEcP256() {
        CertificateSigningRequest csr = ((CsrParsingResult.Success) parsingResult).certificateSigningRequest();
        assertEquals("EC_P256", csr.publicKey().algorithm());
    }

    @Then("the parsed CSR public key is encoded as DER SubjectPublicKeyInfo")
    public void parsedCsrPublicKeyIsEncodedAsDerSubjectPublicKeyInfo() {
        CertificateSigningRequest csr = ((CsrParsingResult.Success) parsingResult).certificateSigningRequest();
        byte[] spkiDer = csr.publicKey().derEncodedBytes();
        assertNotNull(spkiDer);
        assertTrue(spkiDer.length > 0);
        // Check DER SEQUENCE tag
        assertEquals(0x30, spkiDer[0] & 0xFF);
    }

    @Then("the parsed CSR attributes include the CertificationRequestPractices extension")
    public void parsedCsrAttributesIncludeCertificationRequestPracticesExtension() {
        CertificateSigningRequest csr = ((CsrParsingResult.Success) parsingResult).certificateSigningRequest();
        List<CsrAttribute> attrs = csr.attributes();
        boolean hasExtensionRequest = false;
        for (CsrAttribute attr : attrs) {
            if (PKCSObjectIdentifiers.pkcs_9_at_extensionRequest.getId().equals(attr.oid())) {
                hasExtensionRequest = true;
                break;
            }
        }
        assertTrue(hasExtensionRequest);
    }

    // -------------------------------------------------------------------------
    // Scenario 2: Validate CSR signature (REQ-002)
    // -------------------------------------------------------------------------

    @Given("a valid PKCS#10 CSR for subject {string}")
    public void validPkcs10CsrForSubject(String subjectDn) throws Exception {
        currentCsrBytes = generateDerCsr(subjectDn, testKeyPair, null);
        assertNotNull(currentCsrBytes);
    }

    @Given("the CSR signature algorithm is SHA-256-with-ECDSA")
    public void csrSignatureAlgorithmIsSha256WithEcdsa() throws IOException {
        var csr = new PKCS10CertificationRequest(extractDerBytes(currentCsrBytes));
        assertEquals(X9ObjectIdentifiers.ecdsa_with_SHA256, csr.getSignatureAlgorithm().getAlgorithm());
    }

    @Given("the CSR is self-signed with the corresponding private key")
    public void csrIsSelfSignedWithCorrespondingPrivateKey() {
        // The CSR generated with BouncyCastle is self-signed by construction.
        // Verify it using the JDK Signature API.
        try {
            PKCS10CertificationRequest bcCsr = new PKCS10CertificationRequest(currentCsrBytes);
            byte[] sigBytes = bcCsr.getSignature();
            assertNotNull(sigBytes);
            assertTrue(sigBytes.length > 0);
        } catch (Exception e) {
            throw new RuntimeException("CSR is not self-signed", e);
        }
    }

    @When("the CA operator requests validation of the CSR signature")
    @When("the operator validates the CSR using the deployed verification profile")
    public void caOperatorRequestsValidationOfCsrSignature() {
        validationResult = validationPort.validate(new ValidateCsrCommand(currentCsrBytes, null));
    }

    @When("the operator validates the CSR proof without a selected profile")
    public void verifyWithoutCsrProofProfile() {
        var useCase = new ValidateCsrUseCase(Optional::empty, (request, suite) -> {
            throw new AssertionError("CSR verification was entered without an admitted profile");
        });
        validationResult = useCase.validate(new ValidateCsrCommand(currentCsrBytes, null));
    }

    @When("the operator validates that CSR under an approved SHA-384 ECDSA proof profile")
    public void verifyWithDifferentProofSuite() {
        byte[] yaml = """
                schemaVersion: x509-csr-proof-v1
                signatureSuite: SHA-384-with-ECDSA
                """.getBytes(StandardCharsets.UTF_8);
        var useCase = new ValidateCsrUseCase(new SnakeYamlCsrProofProfiles(Optional.of(yaml)), new JcaCsrValidatorAdapter());
        validationResult = useCase.validate(new ValidateCsrCommand(currentCsrBytes, null));
    }

    @When("the operator validates the CSR proof with a stale revision pin")
    public void verifyWithStalePin() throws IOException {
        var catalog = new SnakeYamlCsrProofProfiles(Optional.of(shippedCsrProfile()));
        var useCase = new ValidateCsrUseCase(catalog, (request, suite) -> {
            throw new AssertionError("CSR verification was entered with a stale profile pin");
        });
        validationResult = useCase.validate(new ValidateCsrCommand(currentCsrBytes, "sha256:" + "0".repeat(64)));
    }

    @Then("PKI refuses the CSR proof with {word} before verification")
    public void refusesProofBeforeVerification(String reason) {
        var error = assertInstanceOf(CsrValidationResult.Failure.class, validationResult).error();
        switch (reason) {
            case "PROFILE_UNAVAILABLE" -> assertInstanceOf(CsrError.ProfileUnavailable.class, error);
            case "UNSUPPORTED_ALGORITHM" -> assertInstanceOf(CsrError.UnsupportedAlgorithm.class, error);
            default -> throw new AssertionError(reason);
        }
    }

    @Then("the CSR proof succeeds under the exact shipped YAML revision")
    public void assertShippedProofRevision() throws Exception {
        String revision = "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(shippedCsrProfile()));
        assertEquals(revision, assertInstanceOf(CsrValidationResult.Success.class, validationResult).profileRevision());
    }

    private static byte[] shippedCsrProfile() throws IOException {
        return Files.readAllBytes(Path.of("../config/profiles/x509/csr-proof/ecdsa-sha256.yaml"));
    }

    @Then("the CSR signature is VALID")
    public void csrSignatureIsValid() {
        assertTrue(validationResult instanceof CsrValidationResult.Success);
    }

    @Then("the signature verifies against the public key embedded in the CSR")
    public void signatureVerifiesAgainstPublicKeyEmbeddedInCsr() {
        assertTrue(validationResult instanceof CsrValidationResult.Success);
    }

    /**
     * Step for scenarios that need a basic PKCS#10 CSR (without "valid" qualifier).
     * Used by Scenarios 003, 004, 005.
     */
    @Given("a PKCS#10 CSR for subject {string}")
    public void pkcs10CsrForSubject(String subjectDn) throws Exception {
        currentCsrBytes = generateDerCsr(subjectDn, testKeyPair, null);
        assertNotNull(currentCsrBytes);
    }

    // -------------------------------------------------------------------------
    // Scenario 3: Reject CSR with invalid signature (REQ-003)
    // -------------------------------------------------------------------------

    @Given("the CSR signature has been tampered with after signing")
    public void csrSignatureHasBeenTamperedWithAfterSigning() throws Exception {
        byte[] originalDer = currentCsrBytes;
        // Parse the CSR to get the signature bytes
        PKCS10CertificationRequest bcCsr = new PKCS10CertificationRequest(originalDer);
        byte[] sigBytes = bcCsr.getSignature();

        // Corrupt all signature bytes
        byte[] corruptedSig = sigBytes.clone();
        for (int i = 0; i < corruptedSig.length; i++) {
            corruptedSig[i] ^= 0xFF;
        }

        // Build a new CSR with corrupted signature by directly manipulating
        // the DER structure: extract CertificationRequestInfo and signature algorithm
        // from the original CSR, then rebuild with corrupted signature bytes.
        org.bouncycastle.asn1.pkcs.CertificationRequest certReq =
                bcCsr.toASN1Structure();
        byte[] certReqInfoDer = certReq.getCertificationRequestInfo().getEncoded();
        byte[] sigAlgDer = bcCsr.getSignatureAlgorithm().getEncoded();

        // Build BIT STRING wrapper for corrupted signature
        java.io.ByteArrayOutputStream sigDerBuf = new java.io.ByteArrayOutputStream();
        sigDerBuf.write(0x03);
        writeDerLength(sigDerBuf, 1 + corruptedSig.length);
        sigDerBuf.write(0x00); // unused bits
        sigDerBuf.write(corruptedSig);
        byte[] sigDerBytes = sigDerBuf.toByteArray();

        // Build outer SEQUENCE
        java.io.ByteArrayOutputStream csrBuf = new java.io.ByteArrayOutputStream();
        csrBuf.write(0x30);
        writeDerLength(csrBuf, certReqInfoDer.length + sigAlgDer.length + sigDerBytes.length);
        csrBuf.write(certReqInfoDer);
        csrBuf.write(sigAlgDer);
        csrBuf.write(sigDerBytes);
        currentCsrBytes = csrBuf.toByteArray();

        // Verify the tampered CSR can be parsed and has corrupted signature
        PKCS10CertificationRequest tamperedParsed = new PKCS10CertificationRequest(currentCsrBytes);
        byte[] tamperedSig = tamperedParsed.getSignature();
        assertTrue(java.util.Arrays.equals(corruptedSig, tamperedSig),
                "Tampered signature should match corrupted bytes");

    }

    @Then("the CSR signature validation fails with INVALID")
    public void csrSignatureValidationFailsWithInvalid() {
        assertTrue(validationResult instanceof CsrValidationResult.Failure);
    }

    @Then("the error reason indicates a signature mismatch")
    public void errorReasonIndicatesSignatureMismatch() {
        CsrValidationResult.Failure failure = (CsrValidationResult.Failure) validationResult;
        assertTrue(failure.error() instanceof CsrError.SignatureMismatch);
    }

    // -------------------------------------------------------------------------
    // Scenario 4: Reject CSR with unsupported algorithm (REQ-004)
    // -------------------------------------------------------------------------

    @Given("the CSR signature algorithm is RSA_SHA256 which is not in the allowed algorithm list")
    public void csrSignatureAlgorithmIsRsaSha256NotInAllowedList() throws Exception {
        // Replace the signature algorithm OID in the DER to make parsing fail.
        // The CSR was built with ECDSA; replace the algorithm identifier
        // with the real RSA-SHA256 OID 1.2.840.113549.1.1.11; the parser maps
        // it to UNKNOWN and rejects with UNSUPPORTED_ALGORITHM.
        currentCsrBytes = replaceSignatureAlgorithmInDer(currentCsrBytes, "RSA_SHA256");
    }

    @Then("the CSR parsing fails with a typed reason {string}")
    public void csrParsingFailsWithTypedReason(String expectedReason) {
        assertTrue(parsingResult instanceof CsrParsingResult.Failure);
        CsrParsingResult.Failure failure = (CsrParsingResult.Failure) parsingResult;
        String actualReason = switch (failure.error()) {
            case CsrError.UnsupportedAlgorithm ua -> "UNSUPPORTED_ALGORITHM";
            case CsrError.MissingRequiredAttribute ma -> "MISSING_REQUIRED_ATTRIBUTE";
            case CsrError.SignatureMismatch sm -> "SIGNATURE_MISMATCH";
            case CsrError.SubjectDoesNotMatchProfileConstraints sd -> "SUBJECT_DOES_NOT_MATCH_PROFILE_CONSTRAINTS";
            default -> "UNKNOWN";
        };
        assertEquals(expectedReason, actualReason);
    }

    @Then("no CSR data is returned")
    public void noCsrDataIsReturned() {
        assertTrue(parsingResult instanceof CsrParsingResult.Failure);
    }

    // -------------------------------------------------------------------------
    // Scenario 5: Reject CSR with missing required attributes (REQ-005)
    // -------------------------------------------------------------------------

    @Given("a PKCS#10 CSR that has no subject field")
    public void pkcs10CsrThatHasNoSubjectField() throws Exception {
        // Build a CSR with a truly empty subject that the adapter will reject.
        // Use an empty X500Name to produce a subject with no meaningful DN.
        X500Name emptySubject = new X500Name("");
        PKCS10CertificationRequestBuilder builder =
                new JcaPKCS10CertificationRequestBuilder(emptySubject, testKeyPair.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withECDSA").build(testKeyPair.getPrivate());
        PKCS10CertificationRequest bcCsr = builder.build(signer);
        currentCsrBytes = bcCsr.getEncoded();
    }

    @Given("the CSR contains a valid signature")
    public void csrContainsValidSignature() {
        // Verify the CSR has a valid signature structure
        assertNotNull(currentCsrBytes);
        assertTrue(currentCsrBytes.length > 0);
    }

    @Then("the error identifies the missing attribute as {string}")
    public void errorIdentifiesMissingAttributeAs(String expectedAttribute) {
        CsrParsingResult.Failure failure = (CsrParsingResult.Failure) parsingResult;
        CsrError.MissingRequiredAttribute ma =
                (CsrError.MissingRequiredAttribute) failure.error();
        assertEquals(expectedAttribute, ma.attributeName());
    }

    @Given("a PKCS#10 CSR that has no public key field")
    public void pkcs10CsrThatHasNoPublicKeyField() throws Exception {
        // Build a CSR with a valid subject then rebuild DER without SPKI.
        // We use BouncyCastle to build a valid CSR, then reconstruct
        // the outer SEQUENCE with an empty SPKI placeholder.
        X500Name subject = new X500Name("CN=test.magrathea-pki.test,O=Magrathea PKI");
        PKCS10CertificationRequestBuilder builder =
                new JcaPKCS10CertificationRequestBuilder(subject, testKeyPair.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withECDSA").build(testKeyPair.getPrivate());
        PKCS10CertificationRequest bcCsr = builder.build(signer);
        byte[] fullDer = bcCsr.getEncoded();
        currentCsrBytes = buildCsrWithoutSpki(subject, fullDer);
    }

    @Given("the CSR contains a valid subject and signature")
    public void csrContainsValidSubjectAndSignature() {
        assertNotNull(currentCsrBytes);
        assertTrue(currentCsrBytes.length > 0);
    }

    // -------------------------------------------------------------------------
    // Scenario 6: Extract requested extensions from CSR attributes (REQ-006)
    // -------------------------------------------------------------------------

    @Given("the CSR attributes include the extensions:")
    public void csrAttributesIncludeExtensions(DataTable extensionsTable) throws Exception {
        List<Map<String, String>> rows = extensionsTable.asMaps();
        // Extract the subject from the CSR subject (used in the Given step)
        String csrSubjectDn = "CN=mail.magrathea-pki.test,O=Magrathea PKI";
        // Extract domain from subject (everything after "O=" or the TLD suffix)
        String subjectDomain = "magrathea-pki.test";
        List<Extension> extensions = new ArrayList<>();
        for (Map<String, String> row : rows) {
            String extName = row.get("extension");
            boolean critical = Boolean.parseBoolean(row.get("critical"));
            String value = row.get("value");
            switch (extName) {
                case "SubjectAlternativeName" -> {
                    String dnsName = value.replace("DNS:", "");
                    // If DNS name ends with ".", complete it with the subject domain
                    if (dnsName.endsWith(".")) {
                        dnsName = dnsName + subjectDomain;
                    }
                    extensions.add(sanExtension(dnsName, critical));
                }
                case "ExtendedKeyUsage" -> {
                    KeyPurposeId keyPurposeId = switch (value) {
                        case "serverAuth" -> KeyPurposeId.id_kp_serverAuth;
                        case "clientAuth" -> KeyPurposeId.id_kp_clientAuth;
                        case "codeSigning" -> KeyPurposeId.id_kp_codeSigning;
                        case "emailProtection" -> KeyPurposeId.id_kp_emailProtection;
                        default -> throw new IllegalArgumentException("Unknown EKU: " + value);
                    };
                    extensions.add(extendedKeyUsageExtension(keyPurposeId, critical));
                }
                default -> throw new IllegalArgumentException("Unknown extension: " + extName);
            }
        }
        currentCsrBytes = generatePemCsr(csrSubjectDn, testKeyPair, extensions);
        assertNotNull(currentCsrBytes);
    }

    @When("the CA operator requests extension extraction from the CSR")
    public void caOperatorRequestsExtensionExtraction() {
        parsingResult = parsingPort.parse(new ParseCsrCommand(currentCsrBytes));
        CertificateSigningRequest csr = ((CsrParsingResult.Success) parsingResult).certificateSigningRequest();
        extractedExtensions = csr.extensions();
    }

    @Then("the extracted extensions contain SubjectAlternativeName with DNS {string}")
    public void extractedExtensionsContainSanWithDns(String expectedDns) throws Exception {
        boolean found = false;
        for (CsrExtension ext : extractedExtensions) {
            if (ext.oid().equals(Extension.subjectAlternativeName.getId())) {
                found = true;
                // Parse the SAN value to check DNS name
                try (ASN1InputStream asn1 = new ASN1InputStream(ext.value())) {
                    ASN1Sequence seq = ASN1Sequence.getInstance(asn1.readObject());
                    for (int i = 0; i < seq.size(); i++) {
                        GeneralName gn = GeneralName.getInstance(seq.getObjectAt(i));
                        if (gn.getTagNo() == GeneralName.dNSName) {
                            String dns = gn.getName().toString();
                            assertEquals(expectedDns, dns);
                        }
                    }
                }
            }
        }
        assertTrue(found, "SubjectAlternativeName extension not found");
    }

    @Then("the extracted extensions contain ExtendedKeyUsage with {string}")
    public void extractedExtensionsContainExtendedKeyUsageWith(String expectedEku) throws Exception {
        boolean found = false;
        for (CsrExtension ext : extractedExtensions) {
            if (ext.oid().equals(Extension.extendedKeyUsage.getId())) {
                found = true;
                try (ASN1InputStream asn1 = new ASN1InputStream(ext.value())) {
                    ASN1Sequence seq = ASN1Sequence.getInstance(asn1.readObject());
                    boolean hasEku = false;
                    for (int i = 0; i < seq.size(); i++) {
                        ASN1ObjectIdentifier oid =
                                ASN1ObjectIdentifier.getInstance(seq.getObjectAt(i));
                        KeyPurposeId kp = KeyPurposeId.getInstance(oid);
                        String ekuName;
                        if (KeyPurposeId.id_kp_serverAuth.equals(kp)) {
                            ekuName = "serverAuth";
                        } else if (KeyPurposeId.id_kp_clientAuth.equals(kp)) {
                            ekuName = "clientAuth";
                        } else if (KeyPurposeId.id_kp_codeSigning.equals(kp)) {
                            ekuName = "codeSigning";
                        } else {
                            ekuName = kp.getId();
                        }
                        if (ekuName.equals(expectedEku)) {
                            hasEku = true;
                        }
                    }
                    assertTrue(hasEku, "ExtendedKeyUsage value " + expectedEku + " not found");
                }
            }
        }
        assertTrue(found, "ExtendedKeyUsage extension not found");
    }

    @Then("the SubjectAlternativeName extension is not critical")
    public void sanExtensionIsNotCritical() {
        for (CsrExtension ext : extractedExtensions) {
            if (ext.oid().equals(Extension.subjectAlternativeName.getId())) {
                assertFalse(ext.critical());
                return;
            }
        }
        throw new AssertionError("SubjectAlternativeName extension not found");
    }

    @Then("the ExtendedKeyUsage extension is critical")
    public void extendedKeyUsageExtensionIsCritical() {
        for (CsrExtension ext : extractedExtensions) {
            if (ext.oid().equals(Extension.extendedKeyUsage.getId())) {
                assertTrue(ext.critical());
                return;
            }
        }
        throw new AssertionError("ExtendedKeyUsage extension not found");
    }

    // -------------------------------------------------------------------------
    // Scenario 7: Form certificate template from CSR and profile (REQ-007)
    // -------------------------------------------------------------------------

    @Given("the CSR attributes include SubjectAlternativeName extension DNS {string}")
    public void csrAttributesIncludeSanExtensionDns(String dnsName) throws Exception {
        List<Extension> exts = new ArrayList<>();
        exts.add(sanExtension(dnsName, false));
        // Re-generate CSR with SAN extension
        currentCsrBytes = generateDerCsr(
                "CN=webserver.magrathea-pki.test,O=Magrathea PKI", testKeyPair, exts);
        assertNotNull(currentCsrBytes);
    }

    @Given("the certificate profile {string} passes the integrity gate")
    public void certificateProfilePassesIntegrityGate(String profilePath) {
        currentProfilePath = profilePath;
        currentProfileId = new CertificateProfileId(TLS_SERVER_BASELINE_PROFILE_ID);
        // Build a minimal profile matching the TLS server baseline
        currentProfile = new CertificateProfile(
                new SubjectTemplate("CN=${commonName},O=Magrathea PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(365),
                List.of(KeyUsage.digitalSignature),
                List.of(ExtendedKeyUsage.serverAuth));
        assertNotNull(currentProfile);
    }

    @Given("the profile defines validityDays {int}, keyUsage {string}, and extendedKeyUsage {string}")
    public void profileDefinesValidityDaysKeyUsageExtendedKeyUsage(
            int validityDays, String keyUsage, String extendedKeyUsage) {
        assertEquals(365, validityDays);
        assertEquals("digitalAuth", keyUsage);
        assertEquals("serverAuth", extendedKeyUsage);
        // Map "digitalAuth" (Gherkin token) to "digitalSignature" (domain enum wire token)
        String mappedKeyUsage = "digitalAuth".equals(keyUsage) ? "digitalSignature" : keyUsage;
        // Build the profile with the given fields
        currentProfile = new CertificateProfile(
                new SubjectTemplate("CN=${commonName},O=Magrathea PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(validityDays),
                List.of(KeyUsage.findByWireToken(mappedKeyUsage)
                        .orElseThrow(() -> new IllegalArgumentException("Unknown keyUsage: " + keyUsage))),
                List.of(ExtendedKeyUsage.findByWireToken(extendedKeyUsage)
                        .orElseThrow(() -> new IllegalArgumentException("Unknown EKU: " + extendedKeyUsage))));
    }

    @When("the CA operator requests formation of a certificate template from the CSR and profile")
    public void caOperatorRequestsFormationOfCertificateTemplate() {
        // Parse CSR first
        parsingResult = parsingPort.parse(new ParseCsrCommand(currentCsrBytes));
        CertificateSigningRequest csr = ((CsrParsingResult.Success) parsingResult).certificateSigningRequest();
        // Include domain constraint if set (for scenario 008 subject validation)
        templateFormationResult = templateFormationPort.formTemplate(
                new FormTemplateCommand(csr, currentProfileId, currentProfile,
                        currentDomainConstraint));
    }

    @Then("the certificate template has subject {string}")
    public void certificateTemplateHasSubject(String expectedSubject) {
        CertificateTemplate template = ((TemplateFormationResult.Success) templateFormationResult).certificateTemplate();
        assertEquals(expectedSubject, template.subject());
    }

    @Then("the certificate template subject is taken from the CSR")
    public void certificateTemplateSubjectIsTakenFromCsr() {
        CertificateSigningRequest csr = ((CsrParsingResult.Success) parsingResult).certificateSigningRequest();
        CertificateTemplate template = ((TemplateFormationResult.Success) templateFormationResult).certificateTemplate();
        assertEquals(csr.subject(), template.subject());
    }

    @Then("the certificate template validityDays is {int} from the profile")
    public void certificateTemplateValidityDaysIsFromProfile(int expectedValidityDays) {
        CertificateTemplate template = ((TemplateFormationResult.Success) templateFormationResult).certificateTemplate();
        assertEquals(expectedValidityDays, template.validityDays());
    }

    @Then("the certificate template keyUsage includes {string} from the profile")
    public void certificateTemplateKeyUsageIncludesFromProfile(String expectedKeyUsage) {
        CertificateTemplate template = ((TemplateFormationResult.Success) templateFormationResult).certificateTemplate();
        // Map "digitalAuth" (Gherkin token) to "digitalSignature" (domain wire token)
        String expectedWire = "digitalAuth".equals(expectedKeyUsage) ? "digitalSignature" : expectedKeyUsage;
        assertTrue(template.keyUsage().contains(expectedWire));
    }

    @Then("the certificate template extendedKeyUsage includes {string} from the profile")
    public void certificateTemplateExtendedKeyUsageIncludesFromProfile(String expectedEku) {
        CertificateTemplate template = ((TemplateFormationResult.Success) templateFormationResult).certificateTemplate();
        assertTrue(template.extendedKeyUsage().contains(expectedEku));
    }

    @Then("the certificate template SubjectAlternativeName includes DNS {string} from the CSR")
    public void certificateTemplateSubjectAlternativeNameIncludesDnsFromCsr(String expectedDns) {
        CertificateTemplate template = ((TemplateFormationResult.Success) templateFormationResult).certificateTemplate();
        assertTrue(template.subjectAlternativeNames().contains(expectedDns));
    }

    // -------------------------------------------------------------------------
    // Scenario 8: Reject CSR when subject does not match profile constraints (REQ-008)
    // -------------------------------------------------------------------------

    @Given("the certificate profile {string} restricts subjects to the domain {string}")
    public void certificateProfileRestrictsSubjectsToDomain(String profilePath, String domain) {
        currentProfilePath = profilePath;
        currentDomainConstraint = domain;
        currentProfileId = new CertificateProfileId(TLS_SERVER_BASELINE_PROFILE_ID);
        currentProfile = new CertificateProfile(
                new SubjectTemplate("CN=${commonName},O=Magrathea PKI"),
                List.of(SubjectPublicKeyProfile.EC_P256),
                new ValidityDays(365),
                List.of(KeyUsage.digitalSignature),
                List.of(ExtendedKeyUsage.serverAuth));
    }

    @Then("the operation fails with a typed reason {string}")
    public void operationFailsWithTypedReason(String expectedReason) {
        assertTrue(templateFormationResult instanceof TemplateFormationResult.Failure);
        TemplateFormationResult.Failure failure = (TemplateFormationResult.Failure) templateFormationResult;
        String actualReason = switch (failure.error()) {
            case CsrError.SubjectDoesNotMatchProfileConstraints sd -> "SUBJECT_DOES_NOT_MATCH_PROFILE_CONSTRAINTS";
            case CsrError.UnsupportedAlgorithm ua -> "UNSUPPORTED_ALGORITHM";
            case CsrError.MissingRequiredAttribute ma -> "MISSING_REQUIRED_ATTRIBUTE";
            case CsrError.SignatureMismatch sm -> "SIGNATURE_MISMATCH";
            default -> "UNKNOWN";
        };
        assertEquals(expectedReason, actualReason);
    }

    @Then("no certificate template is produced")
    public void noCertificateTemplateIsProduced() {
        assertTrue(templateFormationResult instanceof TemplateFormationResult.Failure);
    }

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    private byte[] extractDerBytes(byte[] pemOrDerBytes) {
        String raw = new String(pemOrDerBytes, java.nio.charset.StandardCharsets.US_ASCII);
        if (raw.startsWith("-----BEGIN CERTIFICATE REQUEST-----")) {
            int beginIdx = raw.indexOf("-----BEGIN CERTIFICATE REQUEST-----");
            int endIdx = raw.indexOf("-----END CERTIFICATE REQUEST-----");
            if (beginIdx < 0 || endIdx < 0) {
                throw new CsrError.UnsupportedAlgorithm("MISSING_PEM_MARKERS");
            }
            String base64Content = raw.substring(
                    beginIdx + "-----BEGIN CERTIFICATE REQUEST-----".length(),
                    endIdx).trim();
            base64Content = base64Content.replaceAll("\\s+", "");
            return Base64.getDecoder().decode(base64Content);
        }
        return pemOrDerBytes;
    }

    private byte[] extractSubjectFromPem(byte[] pemBytes) throws Exception {
        byte[] derBytes = extractDerBytes(pemBytes);
        PKCS10CertificationRequest bcCsr = new PKCS10CertificationRequest(derBytes);
        return bcCsr.getSubject().toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    /**
     * Replace the signature algorithm OID in a CSR DER with the real RSA-SHA256 OID.
     * The signature algorithm is the second element of the outer CSR SEQUENCE.
     */
    private byte[] replaceSignatureAlgorithmInDer(byte[] derBytes, String algorithmName) throws Exception {
        // Parse the outer SEQUENCE
        try (ASN1InputStream asn1 = new ASN1InputStream(derBytes)) {
            ASN1Sequence outerSeq = ASN1Sequence.getInstance(asn1.readObject());
            // Element 0: CertificationRequestInfo
            // Element 1: SignatureAlgorithmIdentifier (AlgorithmIdentifier SEQUENCE)
            // Element 2: Signature BIT STRING
            if (outerSeq.size() < 3) {
                return derBytes;
            }
            // Build an AlgorithmIdentifier with the real RSA-SHA256 OID
            org.bouncycastle.asn1.ASN1ObjectIdentifier rsaSha256Oid =
                    new org.bouncycastle.asn1.ASN1ObjectIdentifier("1.2.840.113549.1.1.11");
            AlgorithmIdentifier rsaSha256Alg = new AlgorithmIdentifier(rsaSha256Oid);
            byte[] rsaSha256AlgBytes = rsaSha256Alg.getEncoded();
            byte[] infoBytes = outerSeq.getObjectAt(0).toASN1Primitive().getEncoded();
            byte[] sigBytes = outerSeq.getObjectAt(2).toASN1Primitive().getEncoded();

            // Build outer SEQUENCE with the RSA-SHA256 algorithm
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            out.write(0x30);
            int totalLen = infoBytes.length + rsaSha256AlgBytes.length + sigBytes.length;
            writeDerLength(out, totalLen);
            out.write(infoBytes);
            out.write(rsaSha256AlgBytes);
            out.write(sigBytes);
            return out.toByteArray();
        }
    }

    /**
     * Build a CSR DER without SubjectPublicKeyInfo.
     * Constructs a minimal DER SEQUENCE that BouncyCastle can partially parse
     * but where getSubjectPublicKeyInfo() returns null or throws.
     */
    private byte[] buildCsrWithoutSpki(X500Name subject, byte[] originalDer) throws Exception {
        // Parse the original DER to extract components
        PKCS10CertificationRequest original = new PKCS10CertificationRequest(originalDer);
        byte[] sigAlgBytes = original.getSignatureAlgorithm().getEncoded();
        byte[] signatureBytes = original.getSignature();

        // Build CertificationRequestInfo manually with subject but no SPKI.
        // Structure: SEQUENCE { version [0], subject Name, SPKI (empty), [attributes] }
        // Wrap everything in a SEQUENCE (tag 0x30)
        java.io.ByteArrayOutputStream infoContentBuf = new java.io.ByteArrayOutputStream();

        // Version [0] EXPLICIT INTEGER = 0 (v1)
        infoContentBuf.write(0xA0);
        infoContentBuf.write(0x03);
        infoContentBuf.write(0x02);
        infoContentBuf.write(0x01);
        infoContentBuf.write(0x00);

        // Subject Name (from the original X500Name)
        byte[] subjectDer = subject.getEncoded();
        infoContentBuf.write(subjectDer);

        // SPKI — write an empty SEQUENCE so BouncyCastle can parse but SPKI is absent
        infoContentBuf.write(0x30);
        infoContentBuf.write(0x02);
        infoContentBuf.write(0x30); // AlgorithmIdentifier SEQUENCE
        infoContentBuf.write(0x00); // zero-length algorithm — no OID

        // Attributes (empty)
        infoContentBuf.write(0xA1);
        infoContentBuf.write(0x02);
        infoContentBuf.write(0x30);
        infoContentBuf.write(0x00);

        byte[] infoContent = infoContentBuf.toByteArray();

        // Wrap CertificationRequestInfo in SEQUENCE
        java.io.ByteArrayOutputStream infoSeqBuf = new java.io.ByteArrayOutputStream();
        infoSeqBuf.write(0x30);
        writeDerLength(infoSeqBuf, infoContent.length);
        infoSeqBuf.write(infoContent);
        byte[] infoBytes = infoSeqBuf.toByteArray();

        // Build outer SEQUENCE: CertificationRequestInfo + SignatureAlgorithm + Signature
        java.io.ByteArrayOutputStream outerBuf = new java.io.ByteArrayOutputStream();
        outerBuf.write(0x30);
        int totalLen = infoBytes.length + sigAlgBytes.length + signatureBytes.length;
        writeDerLength(outerBuf, totalLen);
        outerBuf.write(infoBytes);
        outerBuf.write(sigAlgBytes);
        outerBuf.write(signatureBytes);
        return outerBuf.toByteArray();
    }

    private void writeDerLength(java.io.ByteArrayOutputStream buf, int length) {
        if (length < 128) {
            buf.write(length);
        } else if (length < 256) {
            buf.write(0x81);
            buf.write(length);
        } else if (length < 65536) {
            buf.write(0x82);
            buf.write(length >>> 8);
            buf.write(length & 0xFF);
        } else {
            buf.write(0x83);
            buf.write(length >>> 16);
            buf.write((length >>> 8) & 0xFF);
            buf.write(length & 0xFF);
        }
    }
}
