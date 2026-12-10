package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Validates strict infrastructure text encoding for persisted custody recovery records. */
public final class RecoveryIndexTextEncodingSteps {
    private String recoveryLabel;
    private ByteArrayOutputStream fieldBytes;
    private Throwable encodingFailure;

    @Given("a custody recovery-index label contains an unpaired high surrogate")
    public void malformedRecoveryLabel() {
        recoveryLabel = "recovery-label-" + (char) 0xd800;
    }

    @Given("a custody recovery-index label contains the exact Unicode value {string}")
    public void unicodeRecoveryLabel(String label) {
        recoveryLabel = label;
    }

    @When("infrastructure encodes the bounded recovery-index UTF-8 field")
    public void encodeRecoveryLabel() {
        fieldBytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(fieldBytes)) {
            RecoveryIndexSerializationValidationAdapter.writeString(
                    output, recoveryLabel, 4096, "label");
        } catch (IOException failure) {
            encodingFailure = failure;
        }
    }

    @Then("malformed text is rejected without writing any field bytes")
    public void malformedRecoveryLabelRejected() {
        assertInstanceOf(IOException.class, encodingFailure);
        assertEquals(0, fieldBytes.size());
    }

    @Then("the recovery-index field contains exactly the original strict UTF-8 bytes")
    public void exactRecoveryFieldBytes() {
        byte[] expected = recoveryLabel.getBytes(StandardCharsets.UTF_8);
        byte[] encodedField = fieldBytes.toByteArray();
        assertEquals(expected.length, ByteBuffer.wrap(encodedField).getInt());
        assertArrayEquals(
                expected,
                Arrays.copyOfRange(encodedField, Integer.BYTES, encodedField.length));
    }

    @Then("reading the recovery-index field preserves the exact Unicode text")
    public void exactRecoveryFieldRoundTrip() throws IOException {
        assertEquals(
                recoveryLabel,
                RecoveryIndexSerializationValidationAdapter.readString(
                        new DataInputStream(new ByteArrayInputStream(fieldBytes.toByteArray())),
                        4096,
                        "label"));
    }
}
