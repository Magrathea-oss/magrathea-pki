package com.magrathea.trustengine.canonicalencryption001;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.magrathea.trustengine.application.kms.encryption.envelope.AesGcmEnvelopeCodecPort.AuditEnvelope;
import com.magrathea.trustengine.infrastructure.kms.encryption.AuditEnvelopeCodecAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Verifies strict text encoding at the MAGRAEAD version 1 infrastructure boundary. */
public final class AuditEnvelopeTextEncodingSteps {
    private final AuditEnvelopeCodecAdapter codec = new AuditEnvelopeCodecAdapter();
    private AuditEnvelope envelope;
    private byte[] encodedEnvelope;
    private String malformedToken;
    private byte[] encodedHandle;
    private Throwable encodingFailure;

    @Given("a MAGRAEAD version 1 envelope uses Unicode KeyHandle {string}")
    public void unicodeKeyHandle(String token) {
        envelope = new AuditEnvelope(
                new KeyHandle(token), new byte[12], new byte[] {0x12, 0x34}, new byte[16]);
    }

    @When("infrastructure encodes the MAGRAEAD envelope")
    public void encodeEnvelope() {
        encodedEnvelope = codec.encode(envelope);
    }

    @Then("the envelope keyHandle field contains the exact original strict UTF-8 bytes")
    public void exactKeyHandleBytes() {
        byte[] expected = envelope.keyHandle().token().getBytes(StandardCharsets.UTF_8);
        int keyHandleLength = Short.toUnsignedInt(ByteBuffer.wrap(encodedEnvelope).getShort(12));
        assertEquals(expected.length, keyHandleLength);
        assertArrayEquals(
                expected,
                Arrays.copyOfRange(encodedEnvelope, 14, 14 + keyHandleLength));
    }

    @Then("parsing the envelope preserves its exact KeyHandle and cryptographic fields")
    public void exactEnvelopeRoundTrip() {
        assertEquals(envelope, codec.parse(encodedEnvelope));
    }

    @Given("the MAGRAEAD KeyHandle text contains an unpaired high surrogate")
    public void malformedKeyHandleText() {
        malformedToken = "magraead-key-" + (char) 0xd800;
    }

    @When("infrastructure encodes MAGRAEAD KeyHandle text directly")
    public void encodeMalformedKeyHandleText() {
        try {
            Method encoder = AuditEnvelopeCodecAdapter.class
                    .getDeclaredMethod("encodeKeyHandle", String.class);
            encoder.setAccessible(true);
            encodedHandle = (byte[]) encoder.invoke(null, malformedToken);
        } catch (InvocationTargetException failure) {
            encodingFailure = failure.getCause();
        } catch (ReflectiveOperationException failure) {
            throw new AssertionError("MAGRAEAD strict UTF-8 encoder is unavailable", failure);
        }
    }

    @Then("malformed UTF-16 is rejected before envelope bytes or AAD are produced")
    public void malformedTextRejected() {
        assertInstanceOf(IllegalArgumentException.class, encodingFailure);
        assertNull(encodedHandle);
    }
}
