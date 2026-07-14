package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.InvalidSigningProviderResultException;
import com.magrathea.trustengine.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;

import java.util.Arrays;
import java.util.HexFormat;

public class SigningSuccessResultSpec extends SigningSuccessResultSpecSupport {
    private static final String P256_ORDER =
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-002/007/008/010 — features/kms/key-audit.feature.
     */
    public void it_is_the_exact_immutable_validated_ec_p256_der_success_payload() {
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

        byte[] maximumValidDer = scalarPair(P256_ORDER.substring(0, 63) + "0");
        shouldEqual(maximumValidDer.length, 72);
        shouldEqual(Arrays.equals(
                new SigningSuccessResult(maximumValidDer).derSignature(), maximumValidDer), true);

        assertInvalid(null);
        assertInvalid(new byte[0]);
        assertInvalid(new byte[73]);
        assertInvalid(der("3000"));
        assertInvalid(der("3106020101020101"));
        assertInvalid(der("300602010102010100"));
        assertInvalid(der("3007020101020101"));
        assertInvalid(der("308106020101020101"));
        assertInvalid(der("3003020101"));
        assertInvalid(der("3009020101020101020101"));
        assertInvalid(der("3006020100020101"));
        assertInvalid(der("3006020180020101"));
        assertInvalid(der("300702020001020101"));
        assertInvalid(der("3006030101020101"));
        assertInvalid(der("30050200020101"));
        assertInvalid(scalarPair(P256_ORDER));
    }

    private byte[] scalarPair(String scalarHex) {
        return der("3046022100" + scalarHex + "022100" + scalarHex);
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
