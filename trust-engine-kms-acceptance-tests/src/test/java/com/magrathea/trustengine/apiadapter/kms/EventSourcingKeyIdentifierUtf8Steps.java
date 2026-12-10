package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameAadParser;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameCommitment;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameConstants;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/** Exercises strict key-identifier text boundaries in the event-sourced journal adapter. */
public final class EventSourcingKeyIdentifierUtf8Steps {
    private String keyIdentifier;
    private String commitment;
    private Throwable commitmentFailure;
    private byte[] malformedAad;
    private Throwable aadFailure;

    @Given("the signing-result journal key identifier is described as {string}")
    public void keyIdentifierCase(String identifierCase) {
        keyIdentifier = switch (identifierCase) {
            case "129 strict UTF-8 bytes" -> "k".repeat(129);
            case "an unpaired high surrogate" -> "journal-key-" + (char) 0xd800;
            default -> throw new IllegalArgumentException("Unknown key identifier case");
        };
    }

    @When("event-sourcing infrastructure computes a fixed reservation commitment")
    public void computeFixedReservationCommitment() {
        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] bindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        bindingKey[0] = 1;
        try {
            SigningResultJournalKeys keys =
                    new SigningResultJournalKeys(keyIdentifier, encryptionKey, bindingKey);
            commitment = FrameCommitment.fixedReservationCommitment(
                    keys.keyIdentifier(),
                    new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ"),
                    new byte[32],
                    128,
                    null);
        } catch (IOException | RuntimeException failure) {
            commitmentFailure = failure;
        }
    }

    @Then("strict event-sourcing key identifier encoding fails with an IOException before commitment creation")
    public void invalidKeyIdentifierIsRejectedBeforeCommitment() {
        assertInstanceOf(IOException.class, commitmentFailure);
        assertNull(commitment);
    }

    @Given("an event-sourced signing-result AAD contains malformed UTF-8 in its key identifier")
    public void malformedKeyIdentifierInAad() {
        byte[] operationId = "c2lnbmluZy1vcC0wMDAwMQ".getBytes(StandardCharsets.US_ASCII);
        malformedAad = ByteBuffer.allocate(
                        Integer.BYTES + Short.BYTES * 6 + Long.BYTES + 2
                                + operationId.length + 32 + Integer.BYTES)
                .putInt(512)
                .putShort(FrameConstants.FRAME_VERSION)
                .putShort(FrameConstants.RESERVATION_FRAME)
                .putLong(0L)
                .putShort((short) 2)
                .put((byte) 0xc3)
                .put((byte) 0x28)
                .putShort((short) operationId.length)
                .put(operationId)
                .putShort((short) 32)
                .put(new byte[32])
                .putShort((short) FrameConstants.GCM_NONCE_BYTES)
                .putInt(FrameConstants.GCM_TAG_BITS / Byte.SIZE)
                .array();
    }

    @When("infrastructure parses the event-sourced AAD")
    public void parseEventSourcedAad() {
        try {
            FrameAadParser.parseAad(malformedAad, 512, 0L);
        } catch (IOException | RuntimeException failure) {
            aadFailure = failure;
        }
    }

    @Then("AAD parsing rejects the malformed key identifier with an IOException")
    public void malformedAadKeyIdentifierIsRejected() {
        assertInstanceOf(IOException.class, aadFailure);
    }
}
