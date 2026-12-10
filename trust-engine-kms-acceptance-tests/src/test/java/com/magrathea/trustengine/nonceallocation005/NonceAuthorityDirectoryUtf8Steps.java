package com.magrathea.trustengine.nonceallocation005;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.magrathea.trustengine.kms.key.KeyHandle;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;

/** Verifies exact KeyHandle text at the Nonce Authority v1 directory namespace boundary. */
public final class NonceAuthorityDirectoryUtf8Steps {
    private KeyHandle keyHandle;
    private String directoryBasename;
    private String malformedToken;
    private byte[] encodedHandle;
    private Throwable encodingFailure;

    @Given(
            "a canonical KeyHandle uses the exact Unicode token {string} for its Nonce Authority directory namespace")
    public void unicodeKeyHandle(String token) {
        keyHandle = new KeyHandle(token);
    }

    @When("KMS performs Nonce Authority v1 directory-name serialization directly")
    public void serializeDirectoryName() throws IOException {
        directoryBasename = NonceAuthoritySerializationValidationAdapter
                .encodeDirectoryBasename(keyHandle);
    }

    @Then("the Nonce Authority v1 directory basename is derived from the exact UTF-8 token bytes")
    public void exactDirectoryNameDigest() {
        String expected = NonceAuthorityNamespaceValidationAdapter.directoryBasename(
                keyHandle,
                "NONCE-AUTHORITY-DIR-V1",
                "nonce-authority-",
                ".v1");
        assertEquals(expected, directoryBasename);
    }

    @Given("the Nonce Authority v1 directory key-handle text contains an unpaired high surrogate")
    public void malformedDirectoryHandleText() {
        malformedToken = "nonce-authority-" + (char) 0xd800;
    }

    @When("KMS performs strict Nonce Authority v1 directory KeyHandle UTF-8 encoding directly")
    public void encodeMalformedDirectoryHandle() {
        try {
            encodedHandle = NonceAuthoritySerializationValidationAdapter
                    .encodeDirectoryKeyHandle(malformedToken);
        } catch (IOException failure) {
            encodingFailure = failure;
        }
    }

    @Then("the Nonce Authority v1 directory text encoder rejects malformed UTF-16 before hashing")
    public void malformedDirectoryHandleRejected() {
        assertInstanceOf(IOException.class, encodingFailure);
        assertNull(encodedHandle);
    }
}
