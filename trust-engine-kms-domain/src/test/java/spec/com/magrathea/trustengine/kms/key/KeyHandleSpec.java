package spec.com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.key.InvalidKeyHandleException;
import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.charset.StandardCharsets;

public class KeyHandleSpec extends KeyHandleSpecSupport {
    private static final String INVALID_KEY_HANDLE_MESSAGE =
            "KeyHandle token must be non-empty and contain well-formed Unicode";

    public void it_preserves_a_non_null_opaque_token() {
        String opaqueToken = "custody-internal:key/7f31";

        shouldBeARecord();
        beConstructedWith(opaqueToken);

        token().shouldReturn(opaqueToken);

        KeyHandleSpec nullHandle = new KeyHandleSpec();
        nullHandle.beConstructedWith((String) null);
        nullHandle.shouldThrow(NullPointerException.class).duringInstantiation();
    }

    public void it_rejects_an_empty_token() {
        try {
            new KeyHandle("");
            throw new AssertionError("Expected an empty KeyHandle token to be rejected");
        } catch (InvalidKeyHandleException invalidHandle) {
            shouldEqual(invalidHandle.getMessage(), INVALID_KEY_HANDLE_MESSAGE);
        }
    }

    /**
     * Infrastructure admission, not the domain value, owns the bounded UTF-8 wire contract.
     */
    public void it_preserves_an_opaque_token_larger_than_the_infrastructure_wire_bound() {
        String token = "€".repeat(86);
        shouldEqual(token.getBytes(StandardCharsets.UTF_8).length, 258);

        KeyHandle keyHandle;
        try {
            keyHandle = new KeyHandle(token);
        } catch (InvalidKeyHandleException rejectedByDomain) {
            throw new AssertionError(
                    "KeyHandle domain must not apply the infrastructure wire bound",
                    rejectedByDomain);
        }
        shouldEqual(keyHandle.token(), token);
        shouldEqual(keyHandle, new KeyHandle(token));
    }

    /**
     * REQ-KMS-ENCRYPTION-001 — features/kms/key-handle-admission.feature
     */
    public void it_rejects_unpaired_surrogates_as_malformed_opaque_text() {
        String decomposedToken = "key-e\u0301-\uD83D\uDD11";
        String composedToken = "key-\u00E9-\uD83D\uDD11";

        KeyHandle exactHandle = new KeyHandle(decomposedToken);
        shouldEqual(exactHandle.token(), decomposedToken);
        shouldEqual(exactHandle.equals(new KeyHandle(composedToken)), false);

        String[] malformedTokens = {
                "\uD800",
                "\uDC00",
                "\uDC00\uD800"
        };

        for (String malformedToken : malformedTokens) {
            try {
                new KeyHandle(malformedToken);
                throw new AssertionError("Expected malformed UTF-16 to be rejected");
            } catch (InvalidKeyHandleException invalidHandle) {
                shouldEqual(
                        invalidHandle.getMessage(),
                        INVALID_KEY_HANDLE_MESSAGE);
                shouldEqual(invalidHandle.getMessage().contains(malformedToken), false);
            }
        }
    }
}
