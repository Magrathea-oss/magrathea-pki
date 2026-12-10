package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.JournalDecodedTerminal;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.WireHelper;
import com.magrathea.trustengine.infrastructure.kms.journal.codec.TerminalPayloadDecoder;
import com.magrathea.trustengine.infrastructure.kms.journal.codec.ResultDecoder;
import com.magrathea.trustengine.infrastructure.kms.journal.codec.TerminalPayloadEncoder;
import com.magrathea.trustengine.infrastructure.kms.signing.FixedWidthSigningRequestFingerprintCodecAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

public final class SigningTerminalPayloadUtf8Steps {
    private byte[] payload;
    private JournalDecodedTerminal decoded;
    private IOException decodingFailure;
    private byte[] failureResultPayload;
    private IOException failureResultDecodingFailure;
    private String callerIdentity;
    private byte[] encodedCallerIdentity;
    private IOException encodingFailure;
    private SigningRequestBinding terminalBinding;
    private String intentCommitment;
    private byte[] encodedTerminalPayload;
    private IOException terminalEncodingFailure;

    @Given("a signing terminal payload contains malformed UTF-8 in its caller identity field")
    public void malformedCallerIdentityBytes() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            output.writeByte(FrameConstants.LEGACY_TERMINAL_PAYLOAD_VERSION);
            writeField(output, new byte[] {(byte) 0xc3, 0x28});
            writeField(output, "KH-001".getBytes(StandardCharsets.UTF_8));
            writeField(output, "SIGN_CONTENT".getBytes(StandardCharsets.US_ASCII));
            writeField(output, "SHA_256_WITH_ECDSA".getBytes(StandardCharsets.US_ASCII));
            writeField(output, new byte[FrameConstants.REQUEST_FINGERPRINT_BYTES]);
            writeField(output, new byte[] {FrameConstants.UNCERTAIN_RESULT});
        }
        payload = bytes.toByteArray();
    }

    @Given("a signing terminal payload contains a {int}-byte request fingerprint field")
    public void malformedRequestFingerprintLength(int length) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            output.writeByte(FrameConstants.LEGACY_TERMINAL_PAYLOAD_VERSION);
            writeField(output, "caller".getBytes(StandardCharsets.UTF_8));
            writeField(output, "KH-001".getBytes(StandardCharsets.UTF_8));
            writeField(output, "SIGN_CONTENT".getBytes(StandardCharsets.US_ASCII));
            writeField(output, "SHA_256_WITH_ECDSA".getBytes(StandardCharsets.US_ASCII));
            writeField(output, new byte[length]);
            writeField(output, new byte[] {FrameConstants.UNCERTAIN_RESULT});
        }
        payload = bytes.toByteArray();
    }

    @Given("a signing terminal payload contains a non-ASCII byte in the {string} field")
    public void malformedTerminalAscii(String wireField) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            boolean commitment = wireField.equals("intent commitment");
            output.writeByte(commitment
                    ? FrameConstants.LINKED_TERMINAL_PAYLOAD_VERSION
                    : FrameConstants.LEGACY_TERMINAL_PAYLOAD_VERSION);
            if (commitment) {
                byte[] invalidCommitment = new byte[FrameConstants.COMMITMENT_BYTES];
                invalidCommitment[0] = (byte) 0x80;
                writeField(output, invalidCommitment);
            }
            writeField(output, "caller".getBytes(StandardCharsets.UTF_8));
            writeField(output, "KH-001".getBytes(StandardCharsets.UTF_8));
            writeField(output, wireField.equals("operation kind")
                    ? new byte[] {(byte) 0x80}
                    : "SIGN_CONTENT".getBytes(StandardCharsets.US_ASCII));
            writeField(output, wireField.equals("signing scheme")
                    ? new byte[] {(byte) 0x80}
                    : "SHA_256_WITH_ECDSA".getBytes(StandardCharsets.US_ASCII));
            writeField(output, new byte[FrameConstants.REQUEST_FINGERPRINT_BYTES]);
            writeField(output, new byte[] {FrameConstants.UNCERTAIN_RESULT});
        }
        payload = bytes.toByteArray();
    }

    @Given("a persisted signing failure result contains a non-ASCII failure-code byte")
    public void malformedFailureCodeAscii() {
        failureResultPayload = new byte[] {
            FrameConstants.FAILURE_RESULT, 0, 1, (byte) 0x80
        };
    }

    @When("the terminal payload decoder parses the signing result")
    public void decodeTerminalPayload() {
        try {
            decoded = TerminalPayloadDecoder.decode(
                    new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ"), payload,
                    new FixedWidthSigningRequestFingerprintCodecAdapter());
        } catch (IOException malformedPayload) {
            decodingFailure = malformedPayload;
        }
    }

    @Then("request fingerprint length is rejected before a request binding is returned")
    public void invalidRequestFingerprintLengthIsRejected() {
        assertNotNull(decodingFailure);
        assertNull(decoded);
    }

    @When("the signing result decoder parses the result")
    public void decodeFailureResult() {
        try {
            ResultDecoder.decode(failureResultPayload);
        } catch (IOException malformedResult) {
            failureResultDecodingFailure = malformedResult;
        }
    }

    @Then("caller identity UTF-8 is rejected before a request binding is returned")
    public void malformedCallerIdentityIsRejected() {
        assertNotNull(decodingFailure);
        assertNull(decoded);
    }

    @Then("strict ASCII decoding rejects the {string} field before a request binding is returned")
    public void malformedTerminalAsciiIsRejectedStrictly(String wireField) {
        assertNotNull(decodingFailure);
        assertEquals("Bounded " + wireField + " field is not strict ASCII", decodingFailure.getMessage());
        assertNull(decoded);
    }

    @Then("strict ASCII decoding rejects the failure code")
    public void malformedFailureCodeIsRejectedStrictly() {
        assertNotNull(failureResultDecodingFailure);
        assertEquals("Bounded failure code field is not strict ASCII", failureResultDecodingFailure.getMessage());
    }

    @Given("the caller identity contains an unpaired high surrogate")
    public void malformedCallerIdentityText() {
        callerIdentity = "caller" + (char) 0xd800;
    }

    @When("infrastructure encodes the caller identity as a bounded UTF-8 field")
    public void encodeCallerIdentity() {
        try {
            encodedCallerIdentity = WireHelper.boundedUtf8(
                    callerIdentity, FrameConstants.MAX_CALLER_IDENTITY_BYTES, "caller identity");
        } catch (IOException malformedText) {
            encodingFailure = malformedText;
        }
    }

    @Then("strict caller identity encoding fails with an IOException")
    public void malformedCallerIdentityEncodingIsRejected() {
        assertNotNull(encodingFailure);
        assertNull(encodedCallerIdentity);
    }

    @Given("the signing terminal payload has a non-ASCII intent commitment")
    public void malformedIntentCommitment() {
        terminalBinding = new SigningRequestBinding(
                new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ"),
                "kms-operator",
                new KeyHandle("KH-001"),
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                new SigningRequestFingerprint(0L, 0L, 0L, 0L));
        intentCommitment = "a".repeat(63) + "é";
    }

    @When("infrastructure encodes the signing terminal result")
    public void encodeSigningTerminalResult() {
        try {
            encodedTerminalPayload = TerminalPayloadEncoder.encode(
                    terminalBinding,
                    new SigningUncertainResult(),
                    intentCommitment,
                    java.time.Instant.EPOCH,
                    java.time.Instant.EPOCH,
                    new FixedWidthSigningRequestFingerprintCodecAdapter());
        } catch (IOException malformedCommitment) {
            terminalEncodingFailure = malformedCommitment;
        }
    }

    @Then("malformed intent commitment text is rejected before payload bytes are produced")
    public void malformedIntentCommitmentIsRejected() {
        assertNotNull(terminalEncodingFailure);
        assertNull(encodedTerminalPayload);
    }

    private static void writeField(DataOutputStream output, byte[] value) throws IOException {
        output.writeShort(value.length);
        output.write(value);
    }
}
