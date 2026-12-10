package com.magrathea.trustengine.nonceallocation005;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.magrathea.trustengine.infrastructure.kms.encryption.NonceCodec;
import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.key.KeyHandle;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Verifies exact UTF-8 key-handle bytes in the immutable Nonce Authority v1 format. */
public final class NonceAuthorityKeyHandleUtf8Steps {
    private NonceAuthority authority;
    private byte[] encodedAuthority;
    private String malformedToken;
    private byte[] encodedHandle;
    private Throwable encodingFailure;

    @Given("a canonical KeyHandle uses the exact Unicode token {string} for Nonce Authority v1")
    public void authorityWithUnicodeHandle(String token) {
        authority = new NonceAuthority(
                new KeyHandle(token), new NonceFixedField(0x0102030405060708L));
    }

    @Given("the Nonce Authority v1 key-handle text contains an unpaired high surrogate")
    public void malformedKeyHandleText() {
        malformedToken = "nonce-authority-" + (char) 0xd800;
    }

    @When("KMS performs strict Nonce Authority v1 KeyHandle UTF-8 encoding directly")
    public void encodeMalformedKeyHandleText() {
        try {
            Method encoder = NonceCodec.class.getDeclaredMethod("encodeKeyHandle", String.class);
            encoder.setAccessible(true);
            encodedHandle = (byte[]) encoder.invoke(null, malformedToken);
        } catch (InvocationTargetException failure) {
            encodingFailure = failure.getCause();
        } catch (ReflectiveOperationException failure) {
            throw new AssertionError("Nonce Authority strict UTF-8 encoder is unavailable", failure);
        }
    }

    @Then("the Nonce Authority v1 text encoder rejects malformed UTF-16 before authority serialization")
    public void malformedKeyHandleTextIsRejected() {
        assertInstanceOf(IllegalArgumentException.class, encodingFailure);
        assertNull(encodedHandle);
    }

    @When("KMS performs Nonce Authority v1 serialization directly")
    public void serializeAuthority() throws IOException {
        encodedAuthority = NonceAuthoritySerializationValidationAdapter.encodeAuthority(authority);
    }

    @Then("the Nonce Authority v1 keyHandle field contains the original strict UTF-8 bytes")
    public void exactUtf8HandleBytes() {
        byte[] expected = authority.keyHandle().token().getBytes(StandardCharsets.UTF_8);
        int keyHandleLength = Short.toUnsignedInt(ByteBuffer.wrap(encodedAuthority).getShort(17));
        assertEquals(expected.length, keyHandleLength);
        assertArrayEquals(expected, Arrays.copyOfRange(encodedAuthority, 27, 27 + keyHandleLength));
    }

    @Then("parsing that authority preserves the exact KeyHandle")
    public void exactHandleRoundTrip() throws IOException {
        assertEquals(
                authority,
                NonceAuthoritySerializationValidationAdapter.parseAuthority(encodedAuthority));
    }
}
