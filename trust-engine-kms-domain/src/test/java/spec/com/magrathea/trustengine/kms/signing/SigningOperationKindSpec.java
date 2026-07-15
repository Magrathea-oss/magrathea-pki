package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningOperationKind;

import java.util.Optional;
import java.util.Set;

public class SigningOperationKindSpec extends SigningOperationKindSpecSupport {
    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-009 — features/kms/key-audit.feature.
     */
    public void it_defines_the_complete_operation_kind_comparison_vocabulary_with_exact_stable_wire_tokens() {
        shouldBeAnEnum();

        shouldEqual(Set.of(SigningOperationKind.values()),
                Set.of(SigningOperationKind.SIGN_CONTENT, SigningOperationKind.SIGN_PREHASHED));
        shouldEqual(SigningOperationKind.SIGN_CONTENT.wireToken(), "SIGN_CONTENT");
        shouldEqual(SigningOperationKind.SIGN_PREHASHED.wireToken(), "SIGN_PREHASHED");
        shouldEqual(SigningOperationKind.findByWireToken("SIGN_CONTENT"),
                Optional.of(SigningOperationKind.SIGN_CONTENT));
        shouldEqual(SigningOperationKind.findByWireToken("SIGN_PREHASHED"),
                Optional.of(SigningOperationKind.SIGN_PREHASHED));
        shouldEqual(SigningOperationKind.findByWireToken("sign_content"), Optional.empty());
        shouldEqual(SigningOperationKind.findByWireToken("sign_prehashed"), Optional.empty());
        shouldEqual(SigningOperationKind.findByWireToken(" SIGN_CONTENT"), Optional.empty());
        shouldEqual(SigningOperationKind.findByWireToken("SIGN_CONTENT "), Optional.empty());
        shouldEqual(SigningOperationKind.findByWireToken(" SIGN_PREHASHED"), Optional.empty());
        shouldEqual(SigningOperationKind.findByWireToken("SIGN_PREHASHED "), Optional.empty());
        shouldEqual(SigningOperationKind.findByWireToken(null), Optional.empty());
    }
}
