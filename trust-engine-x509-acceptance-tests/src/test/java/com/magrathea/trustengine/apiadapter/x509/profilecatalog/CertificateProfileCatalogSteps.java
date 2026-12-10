package com.magrathea.trustengine.apiadapter.x509.profilecatalog;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import com.magrathea.trustengine.application.x509.profile.ListCertificateProfilesUseCase;
import com.magrathea.trustengine.application.x509.profile.ListCertificateProfilesUseCase.ListedCertificateProfile;
import com.magrathea.trustengine.infrastructure.x509.profile.SnakeYamlCertificateProfileAdmissionAdapter;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;

public class CertificateProfileCatalogSteps {
    private final SnakeYamlCertificateProfileAdmissionAdapter profileCatalog;
    private final ListCertificateProfilesUseCase listUseCase;
    private List<ListedCertificateProfile> listedProfiles;

    @Autowired
    public CertificateProfileCatalogSteps(
            SnakeYamlCertificateProfileAdmissionAdapter profileCatalog,
            ListCertificateProfilesUseCase listUseCase) {
        this.profileCatalog = profileCatalog;
        this.listUseCase = listUseCase;
    }

    @Given("the TLS server baseline profile is admitted into the profile catalog")
    public void tlsServerBaselineProfileIsAdmitted() {
        String yaml = """
                subjectTemplate: "CN=${commonName},O=Example PKI"
                publicKeyAlgorithms: [EC_P256, RSA_3072]
                validityDays: 397
                keyUsages: [digitalSignature, keyEncipherment]
                extendedKeyUsages: [serverAuth]
                basicConstraints: {ca: false, pathLength: 0}
                """;
        profileCatalog.addFromYaml(yaml.getBytes(StandardCharsets.UTF_8));
    }

    @When("Magrathea lists certificate profiles through the application use case")
    public void listProfilesThroughApplicationUseCase() {
        listedProfiles = listUseCase.list().collectList().block();
        assertNotNull(listedProfiles);
    }

    @Then("the profile listing contains exactly one profile with ID {string}")
    public void profileListingHasExpectedIdentity(String expectedId) {
        assertEquals(1, listedProfiles.size());
        assertEquals(expectedId, listedProfiles.getFirst().profileId().value());
    }

    @Then("the listed profile retains subject template {string}")
    public void listedProfileRetainsSubjectTemplate(String subjectTemplate) {
        assertEquals(subjectTemplate, listedProfiles.getFirst().profile().subjectTemplate().value());
    }
}
