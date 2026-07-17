package spec.com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.key.InvalidKeyHandleException;
import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.charset.StandardCharsets;

public class KeyHandleSpec extends KeyHandleSpecSupport {
    private static final String INVALID_KEY_HANDLE_MESSAGE =
            "KeyHandle token must be non-empty and not exceed 255 UTF-8 bytes";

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
     * Accepted ADR 0012; REQ-KMS-KEY-AUDIT-004 — features/kms/key-audit.feature
     */
    public void it_accepts_only_opaque_tokens_of_at_most_255_utf8_bytes() {
        String boundaryToken = "€".repeat(85);
        shouldEqual(boundaryToken.getBytes(StandardCharsets.UTF_8).length, 255);

        KeyHandle boundaryHandle = new KeyHandle(boundaryToken);
        shouldEqual(boundaryHandle.token(), boundaryToken);
        shouldEqual(boundaryHandle, new KeyHandle(boundaryToken));
        shouldEqual(boundaryHandle.hashCode(), new KeyHandle(boundaryToken).hashCode());

        String oversizedToken = boundaryToken + "a";
        shouldEqual(oversizedToken.length(), 86);
        shouldEqual(oversizedToken.getBytes(StandardCharsets.UTF_8).length, 256);

        try {
            new KeyHandle(oversizedToken);
            throw new AssertionError("Expected an oversized KeyHandle token to be rejected");
        } catch (InvalidKeyHandleException invalidHandle) {
            shouldEqual(
                    invalidHandle.getMessage(),
                    INVALID_KEY_HANDLE_MESSAGE);
            shouldEqual(invalidHandle.getMessage().contains(oversizedToken), false);
        }
    }

    /**
     * REQ-KMS-KEY-AUDIT-004 — features/kms/key-audit.feature
     */
    public void it_rejects_malformed_utf16_tokens_before_utf8_byte_counting() {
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
