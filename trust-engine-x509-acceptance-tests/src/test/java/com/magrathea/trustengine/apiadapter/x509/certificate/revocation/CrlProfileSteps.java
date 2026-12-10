package com.magrathea.trustengine.apiadapter.x509.certificate.revocation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.magrathea.trustengine.apiadapter.x509.issuerprofile.IssuerSigningProfileFixtures;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningPolicyPort;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlError;
import com.magrathea.trustengine.application.x509.certificate.revocation.CrlSigningIssuerPort.Issuer;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlCommand;
import com.magrathea.trustengine.application.x509.certificate.revocation.GenerateCrlResult;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile.SnakeYamlIssuerSigningProfileCatalog;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.revocation.CrlService;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509CRLHolder;
import reactor.core.publisher.Mono;

public final class CrlProfileSteps {
    private static final CaId ISSUER = RevocationCucumberConfiguration.ROOT_CA_ID;
    private static final Instant EVALUATION_TIME = Instant.parse("2026-10-01T10:00:00Z");
    private ManagedRevocationKeys keys;
    private byte[] yaml;
    private String expectedRevision;
    private GenerateCrlResult result;
    private boolean policyAllows = true;
    private Issuer issuerBinding;

    @Given("a CRL issuer has a usable key but no selected issuer signing profile")
    public void missingProfile() throws Exception {
        keys = new ManagedRevocationKeys();
    }

    @Given("the CRL issuer has the following approved issuer signing profile:")
    public void select(String document) throws Exception {
        keys = new ManagedRevocationKeys();
        yaml = document.getBytes(StandardCharsets.UTF_8);
        expectedRevision = "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(yaml));
    }

    @Given("the active deployment policy denies that profile for CRLs")
    public void deny() {
        policyAllows = false;
    }

    @Given("Key Management disables the CRL issuer key")
    public void disableIssuerKey() {
        keys.disable(ISSUER);
    }

    @Given("the issuer public key differs from the KMS key resolved by the issuer's signing reference")
    public void mismatchedIssuerIdentity() {
        var root = keys.issuer(ISSUER);
        var other = keys.issuer(RevocationCucumberConfiguration.INTERMEDIATE_CA_ID);
        issuerBinding = new Issuer(root.distinguishedName(), root.signingKey(), other.subjectPublicKeyInfo());
    }

    @When("the operator generates the issuer's CRL")
    public void generate() {
        var key = keys.issuer(ISSUER).signingKey();
        var catalog = new SnakeYamlIssuerSigningProfileCatalog(yaml == null ? Map.of() : Map.of(key, yaml));
        var clock = Clock.fixed(EVALUATION_TIME, ZoneOffset.UTC);
        var profiles = new SelectIssuerSigningProfileUseCase(catalog, (reference, operation, profile, instant) -> {
            assertEquals(key, reference);
            assertEquals(IssuerSigningPolicyPort.Operation.CRL_SIGNING, operation);
            assertEquals(EVALUATION_TIME, instant);
            return Mono.just(new IssuerSigningPolicyPort.Decision(IssuerSigningProfileFixtures.POLICY_ID,
                    policyAllows && expectedRevision.equals(profile.revision())));
        }, clock);
        var crl = issuerBinding == null ? keys.useCase(new CrlService(), profiles, clock)
                : keys.useCase(new CrlService(), profiles, clock, id -> Mono.just(issuerBinding));
        result = crl.generateCrl(new GenerateCrlCommand(ISSUER, List.of())).block(Duration.ofSeconds(10));
    }

    @Then("PKI refuses the CRL with {word} and releases no signed document")
    public void refused(String reason) {
        var failure = assertInstanceOf(GenerateCrlResult.Failure.class, result);
        if ("CA_KEY_NOT_FOUND".equals(reason)) {
            assertInstanceOf(CrlError.CaKeyNotFound.class, failure.error());
        } else {
            var error = assertInstanceOf(CrlError.ProfileRejected.class, failure.error());
            assertEquals(reason, error.reason().name());
        }
        assertEquals(0, keys.providerCalls());
    }

    @Then("the signed CRL verifies with the managed issuer key and contains the selected signature suite")
    public void verifies() throws Exception {
        var document = assertInstanceOf(GenerateCrlResult.Success.class, result).document();
        var crl = (X509CRL) CertificateFactory.getInstance("X.509")
                .generateCRL(new ByteArrayInputStream(document.derBytes()));
        crl.verify(keys.publicKey(ISSUER));
        assertEquals(new X500Principal(keys.issuer(ISSUER).distinguishedName()), crl.getIssuerX500Principal());
        var encoded = new X509CRLHolder(document.derBytes()).toASN1Structure();
        assertEquals(X9ObjectIdentifiers.ecdsa_with_SHA256, encoded.getSignatureAlgorithm().getAlgorithm());
        assertNull(encoded.getSignatureAlgorithm().getParameters());
        assertEquals(encoded.getTBSCertList().getSignature(), encoded.getSignatureAlgorithm());
        assertEquals(1, keys.providerCalls());
    }

    @Then("the CRL receipt identifies the exact YAML revision and its deployment policy")
    public void assertReceipt() {
        var selection = assertInstanceOf(GenerateCrlResult.Success.class, result).document().signingSelection();
        assertEquals(expectedRevision, selection.profile().revision());
        assertEquals(IssuerSigningProfileFixtures.POLICY_ID, selection.policyId());
        assertEquals(EVALUATION_TIME, selection.evaluatedAt());
    }

    @After("@issuer-crl-profile")
    public void cleanup() throws Exception {
        if (keys != null) keys.close();
    }
}
