package com.magrathea.trustengine.apiadapter.x509.certificate.revocation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.apiadapter.x509.issuerprofile.IssuerSigningProfileFixtures;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningPolicyPort;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase;
import com.magrathea.trustengine.application.x509.certificate.revocation.CheckCertificateStatusUseCase;
import com.magrathea.trustengine.application.x509.certificate.revocation.CheckStatusCommand;
import com.magrathea.trustengine.application.x509.certificate.revocation.CheckStatusResult;
import com.magrathea.trustengine.application.x509.certificate.revocation.StatusError;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.SignOcspResponseUseCase;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.OcspResponderCredentialPort.Credential;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile.SnakeYamlOcspSigningProfiles;
import com.magrathea.trustengine.infrastructure.x509.certificate.revocation.BouncyCastleOcspResponseEncoderAdapter;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.OcspService;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.Map;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import reactor.core.publisher.Mono;

public final class OcspProfileSteps {
    private static final Instant NOW = Instant.parse("2026-10-01T10:00:00Z");
    private static final CertificateId CERTIFICATE =
            new CertificateId(RevocationCucumberConfiguration.ROOT_CA_ID, BigInteger.valueOf(42));
    private ManagedRevocationKeys keys;
    private OcspResponderCertificateFixture.Certificates certificates;
    private byte[] yaml;
    private String expectedRevision;
    private int providerCallsBeforeRequest;
    private CheckStatusResult result;
    private IssuerSigningProfileException admissionFailure;
    private boolean policyAllows = true;
    private boolean useDifferentManagedKey;

    @Given("a delegated OCSP responder is available without a selected signing profile")
    public void missingProfile() throws Exception {
        keys = new ManagedRevocationKeys();
        certificates = OcspResponderCertificateFixture.issue(keys, NOW);
        providerCallsBeforeRequest = keys.providerCalls();
    }

    @Given("the delegated OCSP responder has the following approved signing profile:")
    public void select(String document) throws Exception {
        missingProfile();
        yaml = document.getBytes(StandardCharsets.UTF_8);
        expectedRevision = "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(yaml));
    }

    @Given("the active deployment policy denies the selected OCSP profile")
    public void deny() {
        policyAllows = false;
    }

    @Given("the responder signing reference resolves to a key other than its delegated certificate")
    public void mismatchedResponderIdentity() {
        useDifferentManagedKey = true;
    }

    @When("the operator requests the certificate's OCSP status")
    public void status() {
        var authorized = certificates.credential();
        var credential = useDifferentManagedKey
                ? new Credential(keys.issuer(RevocationCucumberConfiguration.ROOT_CA_ID).signingKey(),
                        authorized.issuerCertificate(), authorized.responderCertificate())
                : authorized;
        SnakeYamlOcspSigningProfiles catalog;
        try {
            catalog = new SnakeYamlOcspSigningProfiles(yaml == null ? Map.of() : Map.of(credential.signingKey(), yaml));
        } catch (IssuerSigningProfileException failure) {
            admissionFailure = failure;
            return;
        }
        var clock = Clock.fixed(NOW, ZoneOffset.UTC);
        var selector = new SelectIssuerSigningProfileUseCase(IssuerSigningProfileFixtures::admittedFor,
                (key, operation, profile, instant) -> {
                    assertEquals(credential.signingKey(), key);
                    assertEquals(IssuerSigningPolicyPort.Operation.OCSP_RESPONSE, operation);
                    assertEquals(NOW, instant);
                    return Mono.just(new IssuerSigningPolicyPort.Decision(IssuerSigningProfileFixtures.POLICY_ID,
                            policyAllows && expectedRevision.equals(profile.revision())));
                }, clock);
        var signing = new SignOcspResponseUseCase(issuer -> Mono.just(credential), catalog, selector,
                new BouncyCastleOcspResponseEncoderAdapter(keys.worker()), keys.signer());
        result = new CheckCertificateStatusUseCase(id -> Mono.empty(), new OcspService(), signing, clock)
                .checkStatus(new CheckStatusCommand(CERTIFICATE)).block(Duration.ofSeconds(10));
    }

    @Then("PKI refuses the OCSP response with {word} and releases no signed document")
    public void refuses(String reason) {
        var error = assertInstanceOf(CheckStatusResult.Failure.class, result).error();
        assertEquals(reason, assertInstanceOf(StatusError.ResponderProfileRejected.class, error).reason().name());
        assertEquals(providerCallsBeforeRequest, keys.providerCalls());
    }

    @Then("PKI rejects the OCSP profile document before any response provider call")
    public void rejectUnsupportedDigest() {
        assertEquals(IssuerSigningProfileException.Reason.INVALID_YAML, admissionFailure.reason());
        assertNull(result);
        assertEquals(providerCallsBeforeRequest, keys.providerCalls());
    }

    @Then("the OCSP response verifies against the delegated certificate and identifies SHA-256 in CertID")
    public void verify() throws Exception {
        var signed = assertInstanceOf(CheckStatusResult.Success.class, result).responseDocument();
        var ocsp = new OCSPResp(signed.derBytes());
        assertEquals(OCSPResp.SUCCESSFUL, ocsp.getStatus());
        var basic = assertInstanceOf(BasicOCSPResp.class, ocsp.getResponseObject());
        assertEquals(X9ObjectIdentifiers.ecdsa_with_SHA256, basic.getSignatureAlgOID());
        assertNull(basic.getSignatureAlgorithmID().getParameters());
        var certId = basic.getResponses()[0].getCertID();
        assertEquals(NISTObjectIdentifiers.id_sha256, certId.getHashAlgOID());
        assertEquals(CERTIFICATE.serial(), certId.getSerialNumber());
        assertTrue(certId.matchesIssuer(certificates.issuerCertificate(), new JcaDigestCalculatorProviderBuilder().build()));
        assertTrue(basic.isSignatureValid(new JcaContentVerifierProviderBuilder().build(certificates.responderCertificate())));
        assertEquals(providerCallsBeforeRequest + 1, keys.providerCalls());
    }

    @Then("the OCSP receipt identifies the exact YAML revision and deployment policy")
    public void assertReceipt() {
        var selection = assertInstanceOf(CheckStatusResult.Success.class, result).responseDocument().signingSelection();
        assertEquals(expectedRevision, selection.profile().revision());
        assertEquals(IssuerSigningProfileFixtures.POLICY_ID, selection.policyId());
        assertEquals(NOW, selection.evaluatedAt());
    }

    @After("@ocsp-signing-profile")
    public void cleanup() throws Exception {
        if (keys != null) keys.close();
    }
}
