package com.magrathea.trustengine.decryptionfailure004;

import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;

/** Thin isolated glue for the canonical REQ-KMS-ENCRYPTION-004 scenario outline. */
public final class KmsDecryptionFailureSteps {
    private final DecryptionFailureScenarioDriver driver =
            new DecryptionFailureScenarioDriver();

    @Given("authorization, ENABLED lifecycle, intrinsic DECRYPT usage, and configured DECRYPT policy allow the requested AES_256 key")
    public void admissionAllowsRequestedKey() {
        driver.allowAdmission();
    }

    @Given("the submitted input has {string}")
    public void submittedInputHas(String failureCondition) {
        driver.submit(failureCondition);
    }

    @When("KMS attempts to parse and authenticate the submitted MAGRAEAD input")
    public void kmsAttemptsDecryption() {
        driver.attemptParseAndAuthenticate();
    }

    @Then("the only caller-visible result is exactly DECRYPTION_FAILED")
    public void onlyCallerVisibleResultIsDecryptionFailed() {
        driver.assertSingleCallerOutcome();
    }

    @Then("no plaintext byte is released, including provisional provider output")
    public void noPlaintextIsReleased() {
        driver.assertNoPlaintextReleased();
    }

    @Then("the response reveals no failure category, field name, wrong-key indication, provider exception, mechanism, native code, or diagnostic")
    public void responseRevealsNoDetail() {
        driver.assertNoDiagnosticDetail();
    }

    @Then("every attacker-controlled declared length and checked total is validated before slicing, copying, allocating, integer conversion, integer addition, or provider input")
    public void lengthsAreValidatedBeforeUnsafeUse() {
        driver.assertLengthsValidatedBeforeUnsafeUse();
    }

    @Then("no attacker-controlled length drives an unchecked allocation or provider invocation")
    public void lengthsDriveNoUncheckedUse() {
        driver.assertNoUncheckedLengthDrivenProviderEntry();
    }

    @Then("malformed framing is rejected before provider entry while equivalent provider authentication failures retain the same caller-visible outcome")
    public void framingAndAuthenticationFailuresAreUniform() {
        driver.assertMalformedBeforeProviderAndAuthenticationUniform();
    }

    @After("@REQ-KMS-ENCRYPTION-004")
    public void cleanUp() throws Exception {
        driver.close();
    }
}
