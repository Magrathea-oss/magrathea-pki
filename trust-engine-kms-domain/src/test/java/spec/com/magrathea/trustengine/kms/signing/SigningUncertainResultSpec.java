package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;

import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

public class SigningUncertainResultSpec extends SigningUncertainResultSpecSupport {
    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-007/008/010 — features/kms/key-audit.feature.
     * Uncertainty means the provider effect or exact result cannot be established. It is
     * neither definite failure nor success and never authorizes another signing attempt.
     */
    public void it_is_the_code_only_terminal_uncertainty_value_that_never_authorizes_re_signing() {
        shouldBeARecord();
        beConstructedWith();
        outcome().shouldReturn(SigningTerminalOutcome.OUTCOME_UNCERTAIN);
        code().shouldReturn("SIGNING_OUTCOME_UNCERTAIN");

        SigningUncertainResult result = new SigningUncertainResult();
        SigningUncertainResult equalResult = new SigningUncertainResult();
        shouldEqual(result.outcome(), SigningTerminalOutcome.OUTCOME_UNCERTAIN);
        shouldEqual(result.code(), "SIGNING_OUTCOME_UNCERTAIN");
        shouldEqual(result, equalResult);
        shouldEqual(result.hashCode(), equalResult.hashCode());
        shouldEqual(SigningUncertainResult.class.getRecordComponents().length, 0);

        Set<String> publicShape = Arrays.stream(SigningUncertainResult.class.getDeclaredMethods())
                .filter(method -> Modifier.isPublic(method.getModifiers()))
                .map(method -> method.getName())
                .collect(Collectors.toSet());
        shouldEqual(publicShape, Set.of("code", "outcome", "equals", "hashCode", "toString"));
    }
}
