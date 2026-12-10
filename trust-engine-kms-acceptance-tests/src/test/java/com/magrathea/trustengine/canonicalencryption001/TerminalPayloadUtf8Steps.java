package com.magrathea.trustengine.canonicalencryption001;

import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.JournalDecodedTerminal;
import com.magrathea.trustengine.infrastructure.kms.journal.codec.TerminalPayloadDecoder;
import com.magrathea.trustengine.infrastructure.kms.signing.FixedWidthSigningRequestFingerprintCodecAdapter;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Assertions;

public final class TerminalPayloadUtf8Steps {
    private byte[] payload;
    private JournalDecodedTerminal decoded;
    private IOException failure;

    @Given("a terminal journal payload contains malformed UTF-8 in its KeyHandle field")
    public void malformedKeyHandleBytes() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            output.writeByte(FrameConstants.LEGACY_TERMINAL_PAYLOAD_VERSION);
            writeField(output, "caller".getBytes(StandardCharsets.UTF_8));
            writeField(output, new byte[] {(byte) 0xc3, 0x28});
            writeField(output, "SIGN_CONTENT".getBytes(StandardCharsets.US_ASCII));
            writeField(output, "SHA_256_WITH_ECDSA".getBytes(StandardCharsets.US_ASCII));
            writeField(output, new byte[FrameConstants.REQUEST_FINGERPRINT_BYTES]);
            writeField(output, new byte[] {FrameConstants.UNCERTAIN_RESULT});
        }
        payload = bytes.toByteArray();
    }

    @When("the signing journal decodes the terminal payload")
    public void decodeTerminalPayload() {
        try {
            decoded = TerminalPayloadDecoder.decode(
                    new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ"), payload,
                    new FixedWidthSigningRequestFingerprintCodecAdapter());
        } catch (IOException malformedPayload) {
            failure = malformedPayload;
        }
    }

    @Then("malformed KeyHandle UTF-8 is rejected as an invalid terminal payload")
    public void malformedTokenIsRejected() {
        Assertions.assertNotNull(failure);
        Assertions.assertNull(decoded);
    }

    private static void writeField(DataOutputStream output, byte[] value) throws IOException {
        output.writeShort(value.length);
        output.write(value);
    }
}
