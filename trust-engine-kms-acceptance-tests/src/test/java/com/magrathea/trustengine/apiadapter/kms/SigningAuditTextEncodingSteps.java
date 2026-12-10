package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Verifies strict caller-identity text encoding at the signing-audit persistence edge. */
public final class SigningAuditTextEncodingSteps {
    private String callerIdentity;
    private byte[] encodedIdentity;
    private Throwable encodingFailure;

    @Given("the signing-audit caller identity contains an unpaired high surrogate")
    public void malformedCallerIdentity() {
        callerIdentity = "signing-audit-caller-" + (char) 0xd800;
    }

    @Given("the signing-audit caller identity is the exact Unicode value {string}")
    public void unicodeCallerIdentity(String value) {
        callerIdentity = value;
    }

    @When("infrastructure encodes the bounded signing-audit UTF-8 field")
    public void encodeCallerIdentity() {
        try {
            encodedIdentity = SigningAuditTextEncodingValidationAdapter
                    .encodeUtf8(callerIdentity, 512);
        } catch (IOException failure) {
            encodingFailure = failure;
        }
    }

    @Then("malformed signing-audit text is rejected before bytes are produced")
    public void malformedTextRejected() {
        assertInstanceOf(IOException.class, encodingFailure);
        assertNull(encodedIdentity);
    }

    @Then("the signing-audit field contains exactly the original strict UTF-8 bytes")
    public void exactCallerIdentityBytes() {
        assertArrayEquals(
                callerIdentity.getBytes(StandardCharsets.UTF_8), encodedIdentity);
    }
}
