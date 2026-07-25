package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.InvalidSigningProviderResultException;
import com.magrathea.trustengine.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;

import java.util.Arrays;
import java.util.HexFormat;

public class SigningSuccessResultSpec extends SigningSuccessResultSpecSupport {

    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-002/007/008/010 — features/kms/key-audit.feature.
     */
    public void it_is_the_exact_immutable_domain_success_payload() {
        byte[] suppliedDer = der("3006020101020101");

        shouldBeARecord();
        beConstructedWith(suppliedDer);
        outcome().shouldReturn(SigningTerminalOutcome.SUCCESS);

        byte[] expectedDer = suppliedDer.clone();
        SigningSuccessResult result = new SigningSuccessResult(suppliedDer);
        suppliedDer[4] = 2;
        shouldEqual(Arrays.equals(result.derSignature(), expectedDer), true);

        byte[] exposedDer = result.derSignature();
        exposedDer[4] = 3;
        shouldEqual(Arrays.equals(result.derSignature(), expectedDer), true);

        SigningSuccessResult equalResult = new SigningSuccessResult(expectedDer.clone());
        shouldEqual(result, equalResult);
        shouldEqual(result.hashCode(), equalResult.hashCode());
        shouldEqual(result.outcome(), SigningTerminalOutcome.SUCCESS);

        assertInvalid(null);
    }

    private byte[] der(String hex) {
        return HexFormat.of().parseHex(hex);
    }

    private void assertInvalid(byte[] invalidDer) {
        try {
            new SigningSuccessResult(invalidDer);
            throw new AssertionError("Expected an invalid signing provider result to be rejected");
        } catch (InvalidSigningProviderResultException invalidResult) {
            shouldEqual(invalidResult.code(), "SIGNING_PROVIDER_INVALID_RESULT");
            shouldEqual(
                    invalidResult.getMessage(),
                    "Signing provider returned an invalid EC P-256 DER ECDSA-Sig-Value");
        }
    }
}
