package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.InvalidSigningOperationIdException;
import com.magrathea.trustengine.kms.signing.SigningOperationId;

public class SigningOperationIdSpec extends SigningOperationIdSpecSupport {
    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-002/007/008/009 — features/kms/key-audit.feature
     */
    public void it_accepts_only_a_canonical_16_byte_base64url_identity_without_normalization() {
        String canonicalToken = "c2lnbmluZy1vcC0wMDAwMQ";

        shouldBeARecord();
        beConstructedWith(canonicalToken);
        token().shouldReturn(canonicalToken);
        for (char canonicalTail : new char[]{'A', 'Q', 'g', 'w'}) {
            String canonicalTailToken = canonicalToken.substring(0, 21) + canonicalTail;
            shouldEqual(new SigningOperationId(canonicalTailToken).token(), canonicalTailToken);
        }

        SigningOperationId identity = new SigningOperationId(canonicalToken);
        shouldEqual(identity, new SigningOperationId(canonicalToken));
        shouldEqual(identity.hashCode(), new SigningOperationId(canonicalToken).hashCode());
        shouldEqual(identity.equals(new SigningOperationId("C2lnbmluZy1vcC0wMDAwMQ")), false);

        String[] invalidTokens = {
                null,
                "",
                "c2lnbmluZy1vcC0wMDAwM",
                "c2lnbmluZy1vcC0wMDAwMQQ",
                "c2lnbmluZy1vcC0wMDAwMQ==",
                "+2lnbmluZy1vcC0wMDAwMQ",
                "é2lnbmluZy1vcC0wMDAwMQ",
                "c2lnbmluZy1vcC0wMDAwMR"
        };

        for (String invalidToken : invalidTokens) {
            try {
                new SigningOperationId(invalidToken);
                throw new AssertionError("Expected an invalid signing operation identity to be rejected");
            } catch (InvalidSigningOperationIdException invalidIdentity) {
                shouldEqual(invalidIdentity.code(), "INVALID_SIGNING_OPERATION_ID");
                shouldEqual(
                        invalidIdentity.getMessage(),
                        "SigningOperationId must be a canonical 16-byte unpadded base64url token");
                if (invalidToken != null && !invalidToken.isEmpty()) {
                    shouldEqual(invalidIdentity.getMessage().contains(invalidToken), false);
                }
            }
        }
    }
}
