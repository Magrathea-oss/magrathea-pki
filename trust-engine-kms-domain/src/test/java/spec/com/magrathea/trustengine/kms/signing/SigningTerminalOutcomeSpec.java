package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;
import java.util.Set;

public class SigningTerminalOutcomeSpec extends SigningTerminalOutcomeSpecSupport {
    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-002/006/007/008 — features/kms/key-audit.feature.
     * SUCCESS means the exact signature result is durably known; FAILURE means a definite
     * provider failure produced no signature; OUTCOME_UNCERTAIN means the provider effect
     * and result cannot be established and does not imply that retry is safe.
     */
    public void it_defines_the_complete_initial_terminal_result_vocabulary() {
        shouldBeAnEnum();
        shouldEqual(Set.of(SigningTerminalOutcome.values()), Set.of(
                SigningTerminalOutcome.SUCCESS,
                SigningTerminalOutcome.FAILURE,
                SigningTerminalOutcome.OUTCOME_UNCERTAIN));
    }
}
