package com.magrathea.trustengine.canonicaldecryption;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;

/** Thin isolated glue for the canonical REQ-KMS-ENCRYPTION-002 scenario. */
public final class KmsCanonicalDecryptionSteps {
    private final CanonicalDecryptionScenarioDriver driver =
            new CanonicalDecryptionScenarioDriver();

    @Given("caller {string} is authorized to use an ENABLED AES_{int} key with intrinsic usage DECRYPT")
    public void callerIsAuthorized(String caller, int keyBits) {
        assertEquals("data-service", caller);
        assertEquals(256, keyBits);
        driver.authorizeEnabledDecrypt();
    }

    @Given("configured DECRYPT policy allows the operation under the ADR 0012 admission protocol")
    public void configuredPolicyAllows() {
        driver.allowConfiguredPolicy();
    }

    @Given("a strictly valid MAGRAEAD version 1 envelope binds that key's exact opaque KeyHandle and the UTF-8 plaintext bytes of {string}")
    public void validEnvelopeBindsExactKey(String plaintext) {
        driver.buildValidEnvelope(plaintext);
    }

    @Given("the selected provider may produce provisional plaintext during authenticated decryption")
    public void providerMayProduceProvisionalPlaintext() {
        driver.selectProvisionalProviderCapability();
    }

    @When("KMS decrypts the complete envelope with provider-neutral scheme AES_{int}_GCM")
    public void kmsDecrypts(int keyBits) {
        assertEquals(256, keyBits);
        driver.decrypt();
    }

    @Then("the envelope is strictly parsed and its canonical internal AAD is supplied exactly as encoded")
    public void envelopeIsStrictlyParsed() {
        driver.assertStrictParsingAndCanonicalAad();
    }

    @Then("no provisional plaintext crosses the provider\\/application release boundary")
    public void provisionalPlaintextIsWithheld() {
        driver.assertProvisionalPlaintextWithheld();
    }

    @Then("final GCM tag verification authenticates the complete ciphertext and tag before output becomes releasable")
    public void finalAuthenticationPrecedesRelease() {
        driver.assertFinalAuthenticationBeforeRelease();
    }

    @Then("KMS returns exactly the original plaintext bytes of {string} with no partial or additional output")
    public void exactPlaintextIsReturned(String plaintext) {
        driver.assertExactPlaintext(plaintext);
    }

    @After
    public void cleanUp() throws Exception {
        driver.close();
    }
}
