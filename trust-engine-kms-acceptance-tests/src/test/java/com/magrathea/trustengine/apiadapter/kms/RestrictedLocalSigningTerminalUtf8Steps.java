package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalSigningResultJournalAdapter;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;

public final class RestrictedLocalSigningTerminalUtf8Steps {
    private byte[] payload;
    private Object decoded;
    private Throwable decodingFailure;
    private String identityText;
    private String identityRole;
    private int identityMaximum;
    private byte[] encodedIdentity;
    private Throwable encodingFailure;

    @Given("a restricted local terminal payload contains malformed UTF-8 in the {string} field")
    public void malformedIdentityField(String identityField) throws IOException {
        byte[] malformed = {(byte) 0xc3, 0x28};
        byte[] caller = identityField.equals("caller identity")
                ? malformed
                : "certificate-service".getBytes(StandardCharsets.UTF_8);
        byte[] keyHandle = identityField.equals("KeyHandle")
                ? malformed
                : "KH-001".getBytes(StandardCharsets.UTF_8);
        if (!identityField.equals("caller identity") && !identityField.equals("KeyHandle")) {
            throw new IllegalArgumentException("Unsupported identity field");
        }

        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            output.writeByte(1);
            writeBounded(output, caller);
            writeBounded(output, keyHandle);
            writeBounded(output, "SIGN_CONTENT".getBytes(StandardCharsets.US_ASCII));
            writeBounded(output, "SHA_256_WITH_ECDSA".getBytes(StandardCharsets.US_ASCII));
            writeBounded(output, new byte[32]);
            writeBounded(output, new byte[] {3});
        }
        payload = bytes.toByteArray();
    }

    @When("the restricted local signing journal decodes the terminal payload")
    public void decodeTerminalPayload() {
        try {
            Method decoder = RestrictedLocalSigningResultJournalAdapter.class
                    .getDeclaredMethod("decodeTerminalPayload", SigningOperationId.class, byte[].class);
            decoder.setAccessible(true);
            decoded = decoder.invoke(
                    null, new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ"), payload);
        } catch (InvocationTargetException failure) {
            decodingFailure = failure.getCause();
        } catch (ReflectiveOperationException failure) {
            throw new AssertionError("Cannot invoke restricted local terminal decoder", failure);
        }
    }

    @Then("the parser fails closed with the typed signing error {string}")
    public void typedIntegrityFailure(String expectedReason) {
        assertInstanceOf(SigningJournalIntegrityException.class, decodingFailure);
        assertEquals(expectedReason,
                ((SigningJournalIntegrityException) decodingFailure).reason());
        assertNull(decoded);
    }

    @Given("the restricted-local signing identity {string} contains an unpaired high surrogate")
    public void malformedIdentityText(String identityField) {
        identityRole = identityField;
        identityMaximum = switch (identityField) {
            case "caller identity" -> 512;
            case "KeyHandle" -> 255;
            default -> throw new IllegalArgumentException("Unsupported identity field");
        };
        identityText = "invalid" + (char) 0xd800;
    }

    @When("the restricted-local journal encodes that identity field as bounded UTF-8")
    public void encodeIdentityText() {
        try {
            Method encoder = RestrictedLocalSigningResultJournalAdapter.class
                    .getDeclaredMethod("boundedUtf8", String.class, int.class, String.class);
            encoder.setAccessible(true);
            encodedIdentity = (byte[]) encoder.invoke(
                    null, identityText, identityMaximum, identityRole);
        } catch (InvocationTargetException failure) {
            encodingFailure = failure.getCause();
        } catch (ReflectiveOperationException failure) {
            throw new AssertionError("Cannot invoke restricted local UTF-8 encoder", failure);
        }
    }

    @Then("the local journal rejects malformed identity text before persistence")
    public void malformedIdentityEncodingIsRejected() {
        assertInstanceOf(IOException.class, encodingFailure);
        assertNull(encodedIdentity);
    }

    private static void writeBounded(DataOutputStream output, byte[] value) throws IOException {
        output.writeShort(value.length);
        output.write(value);
    }
}
