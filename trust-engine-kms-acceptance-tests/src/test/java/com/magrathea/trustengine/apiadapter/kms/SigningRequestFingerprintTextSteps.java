package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.magrathea.trustengine.infrastructure.kms.signing.FixedWidthSigningRequestFingerprintCodecAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaSigningRequestFingerprintAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;

/** Exercises strict caller-identity encoding through the signing fingerprint infrastructure adapter. */
public final class SigningRequestFingerprintTextSteps {
    private String callerIdentity;
    private SigningRequestFingerprint fingerprint;
    private RuntimeException encodingFailure;

    @Given("the signing-request caller identity is {int} repetitions of {string}")
    public void repeatedCallerIdentity(int repetitions, String text) {
        callerIdentity = text.repeat(repetitions);
    }

    @Given("the signing-request caller identity contains an unpaired high surrogate")
    public void malformedCallerIdentity() {
        callerIdentity = "fingerprint-caller-" + (char) 0xd800;
    }

    @When("infrastructure calculates the strict signing-request fingerprint")
    public void calculateFingerprint() {
        try {
            fingerprint = new JcaSigningRequestFingerprintAdapter().calculate(
                    new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ"),
                    callerIdentity,
                    new KeyHandle("fingerprint-key"),
                    KmsKeyAlgorithm.EC_P256,
                    SigningOperationKind.SIGN_CONTENT,
                    SigningScheme.SHA_256_WITH_ECDSA,
                    "content".getBytes(StandardCharsets.UTF_8),
                    new byte[32]);
        } catch (RuntimeException failure) {
            encodingFailure = failure;
        }
    }

    @Then("a fingerprint is produced for the exact caller identity")
    public void fingerprintPreservesCallerIdentity() {
        assertEquals(512, callerIdentity.getBytes(StandardCharsets.UTF_8).length);
        assertNotNull(fingerprint);
        assertEquals(32,
                new FixedWidthSigningRequestFingerprintCodecAdapter().encode(fingerprint).length);
        assertNull(encodingFailure);
    }

    @Then("caller identity encoding fails before a fingerprint is produced")
    public void invalidCallerIdentityRejected() {
        assertInstanceOf(IllegalArgumentException.class, encodingFailure);
        assertNull(fingerprint);
    }
}
