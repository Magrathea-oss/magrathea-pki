package spec.com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.key.InvalidKeyHandleException;
import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.charset.StandardCharsets;

public class KeyHandleSpec extends KeyHandleSpecSupport {
    public void it_preserves_a_non_null_opaque_token() {
        String opaqueToken = "custody-internal:key/7f31";

        shouldBeARecord();
        beConstructedWith(opaqueToken);

        token().shouldReturn(opaqueToken);

        KeyHandleSpec nullHandle = new KeyHandleSpec();
        nullHandle.beConstructedWith((String) null);
        nullHandle.shouldThrow(NullPointerException.class).duringInstantiation();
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
                    "KeyHandle token must not exceed 255 UTF-8 bytes");
            shouldEqual(invalidHandle.getMessage().contains(oversizedToken), false);
        }
    }
}
