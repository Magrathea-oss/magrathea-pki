package com.magrathea.trustengine.nonceexhaustion006;

import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;

/** Thin glue for the permanent nonce-exhaustion scenario. */
public final class KmsNonceExhaustionSteps {
    private NonceExhaustionScenarioDriver driver;

    @Given("an ENABLED AES_256 key has completed exactly 2^32 hard nonce reservations")
    public void enabledKeyHasCompletedAllReservations() throws Exception {
        driver = new NonceExhaustionScenarioDriver();
        driver.initializeExhaustedEnabledKey();
    }

    @Given("its durable allocator state has nextCounter equal to 2^32")
    public void durableAllocatorIsTerminal() {
        driver.assertDurableTerminalAuthority();
    }

    @Given("authorization, intrinsic usage, and configured policy would otherwise allow both ENCRYPT and DECRYPT")
    public void bothOperationsAreOtherwiseEligible() {
        driver.assertBothOperationsEligible();
    }

    @When("a caller requests another ENCRYPT operation")
    public void callerRequestsEncrypt() {
        driver.requestLaterEncrypt();
    }

    @Then("KMS returns exactly ENCRYPTION_NONCE_EXHAUSTED without reserving, wrapping, or resetting a counter")
    public void exactPermanentExhaustionIsReturned() {
        driver.assertExactPermanentExhaustion();
    }

    @Then("the encryption provider is not invoked")
    public void encryptionProviderIsNotInvoked() {
        driver.assertEncryptionProviderNotInvoked();
    }

    @Then("the key is not implicitly disabled, destroyed, copied, or assigned another fixedField")
    public void keyAndCustodyAreUnchanged() {
        driver.assertKeyAndCustodyUnchanged();
    }

    @When("the caller submits a historically valid MAGRAEAD envelope for DECRYPT")
    public void callerSubmitsHistoricalEnvelope() {
        driver.decryptHistoricalEnvelope();
    }

    @Then("exhaustion does not block that DECRYPT operation while lifecycle and policy remain eligible")
    public void decryptionRemainsEligible() {
        driver.assertHistoricalDecryptionSucceededWithoutAllocatorAccess();
    }

    @After
    public void close() throws Exception {
        if (driver != null) {
            driver.close();
        }
    }
}
