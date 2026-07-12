package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.key.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.key.PlaintextCustodyConfigurationFailure;
import io.cucumber.java.After;
import io.cucumber.java.en.And;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

public class RestrictedPlaintextCustodySteps {
    private static final String ACKNOWLEDGEMENT_CONFIGURATION_KEY =
            "magrathea.kms.plain-file.acknowledge-unencrypted-private-keys";

    private final Path custodyDirectory = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-unacknowledged-plain-key-custody-" + UUID.randomUUID());
    private boolean adapterSelected;
    private boolean plaintextAcknowledged;
    private boolean plaintextPrivateKeyCustodyProhibited;
    private PlaintextCustodyConfigurationFailure startupFailure;

    @Given("active KMS custody constraints prohibit plaintext private-key material")
    public void prohibitPlaintextPrivateKeyMaterial() {
        plaintextPrivateKeyCustodyProhibited = true;
    }

    @Given("the KMS configuration explicitly selects PlainFileKeyStoreAdapter")
    public void explicitlySelectPlainFileKeyStoreAdapter() {
        adapterSelected = true;
    }

    @And("the configuration does not acknowledge that private keys will be stored unencrypted")
    public void omitPlaintextAcknowledgement() {
        plaintextAcknowledged = false;
    }

    @And("the configuration acknowledges that private keys will be stored unencrypted")
    public void acknowledgePlaintextPrivateKeys() {
        plaintextAcknowledged = true;
    }

    @When("the KMS validates its startup configuration")
    public void validateStartupConfiguration() {
        assertTrue(adapterSelected);
        PlaintextPrivateKeyCustodyConstraint constraint = plaintextPrivateKeyCustodyProhibited
                ? PlaintextPrivateKeyCustodyConstraint.PROHIBITED
                : PlaintextPrivateKeyCustodyConstraint.PERMITTED;
        PlainFileKeyStoreConfiguration configuration =
                new PlainFileKeyStoreConfiguration(custodyDirectory, plaintextAcknowledged, constraint);
        try {
            PlainFileKeyStoreAdapter.selected(configuration);
        } catch (PlaintextCustodyConfigurationFailure failure) {
            startupFailure = failure;
        }
    }

    @Then("startup is refused with a configuration error identifying the missing plaintext-custody acknowledgement")
    public void startupIsRefusedWithTypedConfigurationError() {
        assertNotNull(startupFailure, "startup must refuse an unacknowledged plaintext custody adapter");
        assertEquals(ACKNOWLEDGEMENT_CONFIGURATION_KEY, startupFailure.configurationKey());
        assertTrue(startupFailure.getMessage().contains(ACKNOWLEDGEMENT_CONFIGURATION_KEY));
    }

    @Then("selecting PlainFileKeyStoreAdapter is refused before creating custody artifacts")
    public void prohibitedPlaintextCustodyIsRefused() {
        assertNotNull(startupFailure, "startup must refuse plaintext custody prohibited by an active constraint");
        assertEquals(
                PlaintextCustodyConfigurationFailure.Reason.PLAINTEXT_PRIVATE_KEY_CUSTODY_PROHIBITED,
                startupFailure.reason());
        assertEquals(PlaintextPrivateKeyCustodyConstraint.PROHIBITED, startupFailure.custodyConstraint());
        assertTrue(startupFailure.getMessage().contains("PROHIBITED"));
        assertTrue(startupFailure.getMessage().contains("plaintext private-key custody"));
    }

    @And("no plaintext custody directory or key file is created")
    public void noPlaintextCustodyArtifactsAreCreated() {
        assertFalse(Files.exists(custodyDirectory));
    }

    @After
    public void removeUnexpectedCustodyArtifacts() throws IOException {
        if (Files.exists(custodyDirectory)) {
            try (var files = Files.walk(custodyDirectory)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }
}
