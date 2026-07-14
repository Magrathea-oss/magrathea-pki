package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningFailureCode;
import com.magrathea.trustengine.kms.signing.SigningFailureResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;

import java.lang.reflect.RecordComponent;
import java.util.Optional;
import java.util.Set;

public class SigningFailureResultSpec extends SigningFailureResultSpecSupport {
    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-006/007/008/010 — features/kms/key-audit.feature.
     */
    public void it_represents_only_a_definite_provider_failure_with_a_stable_code() {
        shouldBeARecord();

        shouldEqual(Set.of(SigningFailureCode.values()),
                Set.of(SigningFailureCode.SIGNING_PROVIDER_FAILURE));
        shouldEqual(SigningFailureCode.SIGNING_PROVIDER_FAILURE.wireToken(),
                "SIGNING_PROVIDER_FAILURE");
        shouldEqual(SigningFailureCode.findByWireToken("SIGNING_PROVIDER_FAILURE"),
                Optional.of(SigningFailureCode.SIGNING_PROVIDER_FAILURE));
        shouldEqual(SigningFailureCode.findByWireToken("signing_provider_failure"),
                Optional.empty());
        shouldEqual(SigningFailureCode.findByWireToken(" SIGNING_PROVIDER_FAILURE"),
                Optional.empty());
        shouldEqual(SigningFailureCode.findByWireToken("SIGNING_PROVIDER_FAILURE "),
                Optional.empty());
        shouldEqual(SigningFailureCode.findByWireToken("provider-native:0x17"),
                Optional.empty());
        shouldEqual(SigningFailureCode.findByWireToken(null), Optional.empty());

        SigningFailureCode code = SigningFailureCode.SIGNING_PROVIDER_FAILURE;
        beConstructedWith(code);
        outcome().shouldReturn(SigningTerminalOutcome.FAILURE);

        SigningFailureResult result = new SigningFailureResult(
                SigningFailureCode.SIGNING_PROVIDER_FAILURE);
        SigningFailureResult equalResult = new SigningFailureResult(
                SigningFailureCode.SIGNING_PROVIDER_FAILURE);
        shouldEqual(result.code(), SigningFailureCode.SIGNING_PROVIDER_FAILURE);
        shouldEqual(result.outcome(), SigningTerminalOutcome.FAILURE);
        shouldEqual(result, equalResult);
        shouldEqual(result.hashCode(), equalResult.hashCode());

        RecordComponent[] components = SigningFailureResult.class.getRecordComponents();
        shouldEqual(components.length, 1);
        shouldEqual(components[0].getName(), "code");
        shouldEqual(components[0].getType(), SigningFailureCode.class);

        try {
            new SigningFailureResult(null);
            throw new AssertionError("Expected a null signing failure code to be rejected");
        } catch (NullPointerException invalidCode) {
            shouldEqual(invalidCode.getMessage(), "Signing failure code is required");
        }
    }
}
