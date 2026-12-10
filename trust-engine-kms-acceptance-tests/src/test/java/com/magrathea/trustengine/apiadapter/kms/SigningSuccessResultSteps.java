package com.magrathea.trustengine.apiadapter.kms;

import com.magrathea.trustengine.application.kms.signing.InvalidSigningProviderResultException;
import com.magrathea.trustengine.application.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.util.HexFormat;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

public final class SigningSuccessResultSteps {
    private byte[] providerBytes;
    private byte[] expectedBytes;
    private SigningSuccessResult result;

    @Given("the signing provider returned signature bytes {string}")
    public void providerReturnedSignature(String signatureHex) {
        providerBytes = HexFormat.of().parseHex(signatureHex);
        expectedBytes = providerBytes.clone();
        result = new SigningSuccessResult(providerBytes);
    }

    @When("the provider input and an exposed terminal-result copy are mutated")
    public void mutateProviderInputAndResultCopy() {
        providerBytes[4] ^= 1;
        byte[] exposed = result.derSignature();
        exposed[4] ^= 1;
    }

    @Then("the terminal result still contains the original signature bytes")
    public void resultContainsOriginalBytes() {
        assertArrayEquals(expectedBytes, result.derSignature());
        assertEquals(SigningTerminalOutcome.SUCCESS, result.outcome());
        SigningSuccessResult equalResult = new SigningSuccessResult(expectedBytes.clone());
        assertEquals(result, equalResult);
        assertEquals(result.hashCode(), equalResult.hashCode());
    }

    @Then("a missing provider signature is rejected with code {string}")
    public void missingProviderSignatureRejected(String expectedCode) {
        InvalidSigningProviderResultException failure = assertThrows(
                InvalidSigningProviderResultException.class,
                () -> new SigningSuccessResult(null));
        assertEquals(expectedCode, failure.code());
    }
}
