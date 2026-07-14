package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningOperationKind;

import java.util.Optional;
import java.util.Set;

public class SigningOperationKindSpec extends SigningOperationKindSpecSupport {
    public void it_identifies_only_audited_content_signing_with_an_exact_stable_wire_token() {
        shouldBeAnEnum();

        shouldEqual(Set.of(SigningOperationKind.values()), Set.of(SigningOperationKind.SIGN_CONTENT));
        shouldEqual(SigningOperationKind.SIGN_CONTENT.wireToken(), "SIGN_CONTENT");
        shouldEqual(SigningOperationKind.findByWireToken("SIGN_CONTENT"),
                Optional.of(SigningOperationKind.SIGN_CONTENT));
        shouldEqual(SigningOperationKind.findByWireToken("sign_content"), Optional.empty());
        shouldEqual(SigningOperationKind.findByWireToken(" SIGN_CONTENT"), Optional.empty());
        shouldEqual(SigningOperationKind.findByWireToken("SIGN_CONTENT "), Optional.empty());
        shouldEqual(SigningOperationKind.findByWireToken("SIGN_PREHASHED"), Optional.empty());
        shouldEqual(SigningOperationKind.findByWireToken(null), Optional.empty());
    }
}
