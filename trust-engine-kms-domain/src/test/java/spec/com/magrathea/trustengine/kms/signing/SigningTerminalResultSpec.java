package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningFailureCode;
import com.magrathea.trustengine.kms.signing.SigningFailureResult;
import com.magrathea.trustengine.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;

import java.util.HexFormat;
import java.util.Set;

public class SigningTerminalResultSpec extends SigningTerminalResultSpecSupport {
    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-002/006/007/008/010 — features/kms/key-audit.feature.
     * The terminal-result union is exhaustive so later release and recovery decisions cannot
     * accept an unclassified implementation while preserving each result's existing payload.
     */
    public void it_closes_terminal_results_to_success_failure_or_outcome_uncertain() {
        shouldBeAnInterface();

        shouldEqual(SigningTerminalResult.class.isSealed(), true);
        shouldEqual(Set.of(SigningTerminalResult.class.getPermittedSubclasses()), Set.of(
                SigningSuccessResult.class,
                SigningFailureResult.class,
                SigningUncertainResult.class));

        SigningTerminalResult success = new SigningSuccessResult(
                HexFormat.of().parseHex("3006020101020101"));
        SigningTerminalResult failure = new SigningFailureResult(
                SigningFailureCode.SIGNING_PROVIDER_FAILURE);
        SigningTerminalResult uncertain = new SigningUncertainResult();

        shouldEqual(success.outcome(), SigningTerminalOutcome.SUCCESS);
        shouldEqual(failure.outcome(), SigningTerminalOutcome.FAILURE);
        shouldEqual(uncertain.outcome(), SigningTerminalOutcome.OUTCOME_UNCERTAIN);
    }
}
