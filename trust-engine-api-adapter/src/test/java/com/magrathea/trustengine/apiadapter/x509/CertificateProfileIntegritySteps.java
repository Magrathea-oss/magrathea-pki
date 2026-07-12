package com.magrathea.trustengine.apiadapter.x509;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.x509.profile.AdmitCertificateProfileForIdentityFormationUseCase;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionFailure;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionFailureCode;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionResult;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;
import org.springframework.beans.factory.annotation.Autowired;

public class CertificateProfileIntegritySteps {
    private final AdmitCertificateProfileForIdentityFormationUseCase admissionUseCase;
    private byte[] profileYaml;
    private CertificateProfileAdmissionResult admissionResult;

    @Autowired
    public CertificateProfileIntegritySteps(AdmitCertificateProfileForIdentityFormationUseCase admissionUseCase) {
        this.admissionUseCase = admissionUseCase;
    }

    @Given("the YAML profile {string} contains the six v1 fields and an unknown top-level field {string}")
    public void profileContainsSixV1FieldsAndUnknownTopLevelField(String profilePath, String unknownField) {
        this.profileYaml = ("""
                subjectTemplate: "CN=${commonName},O=Example PKI"
                publicKeyAlgorithms: [EC_P256, RSA_3072]
                validityDays: 397
                keyUsages: [digitalSignature, keyEncipherment]
                extendedKeyUsages: [serverAuth]
                basicConstraints: {ca: false}
                %s: false
                """.formatted(unknownField)).getBytes(StandardCharsets.UTF_8);
    }

    @When("Magrathea admits the YAML profile for identity formation")
    public void magratheaAdmitsTheYamlProfileForIdentityFormation() {
        this.admissionResult = admissionUseCase.admit(profileYaml);
    }

    @Then("schema admission fails because {string} is not a CertificateProfile v1 field")
    public void schemaAdmissionFailsForUnknownField(String unknownField) {
        CertificateProfileAdmissionFailure failure = admissionResult.failure().orElseThrow();
        assertEquals(CertificateProfileAdmissionFailureCode.UNKNOWN_FIELD, failure.code());
        assertEquals(unknownField, failure.fieldName());
    }

    @Then("no CertificateProfile model, canonical JSON, digest, or profile ID is produced")
    public void noIdentityOutputIsProduced() {
        assertTrue(admissionResult.certificateProfile().isEmpty());
        assertTrue(admissionResult.canonicalJson().isEmpty());
        assertTrue(admissionResult.digest().isEmpty());
        assertTrue(admissionResult.profileId().isEmpty());
    }

    @Then("the profile cannot pass the integrity gate")
    public void profileCannotPassIntegrityGate() {
        assertFalse(admissionResult.integrityGatePassed());
    }
}
