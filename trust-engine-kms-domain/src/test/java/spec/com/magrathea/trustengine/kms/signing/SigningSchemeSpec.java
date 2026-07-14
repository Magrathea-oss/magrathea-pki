package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningScheme;

import java.util.Optional;
import java.util.Set;

public class SigningSchemeSpec extends SigningSchemeSpecSupport {
    public void it_identifies_the_initial_audited_signing_scheme_with_an_exact_stable_wire_token() {
        shouldBeAnEnum();

        shouldEqual(Set.of(SigningScheme.values()), Set.of(SigningScheme.SHA_256_WITH_ECDSA));
        shouldEqual(SigningScheme.SHA_256_WITH_ECDSA.wireToken(), "SHA_256_WITH_ECDSA");
        shouldEqual(SigningScheme.findByWireToken("SHA_256_WITH_ECDSA"),
                Optional.of(SigningScheme.SHA_256_WITH_ECDSA));
        shouldEqual(SigningScheme.findByWireToken("sha_256_with_ecdsa"), Optional.empty());
        shouldEqual(SigningScheme.findByWireToken(" SHA_256_WITH_ECDSA"), Optional.empty());
        shouldEqual(SigningScheme.findByWireToken("SHA_256_WITH_ECDSA "), Optional.empty());
        shouldEqual(SigningScheme.findByWireToken("SHA_384_WITH_ECDSA"), Optional.empty());
        shouldEqual(SigningScheme.findByWireToken(null), Optional.empty());
    }
}
