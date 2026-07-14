package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;

import java.util.Optional;
import java.util.Set;

public class SigningTerminalOutcomeSpec extends SigningTerminalOutcomeSpecSupport {
    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-002/006/007/008 — features/kms/key-audit.feature.
     * SUCCESS means the exact signature result is durably known; FAILURE means a definite
     * provider failure produced no signature; OUTCOME_UNCERTAIN means the provider effect
     * and result cannot be established and does not imply that retry is safe.
     */
    public void it_defines_the_complete_initial_terminal_result_vocabulary_with_exact_stable_wire_tokens() {
        shouldBeAnEnum();

        shouldEqual(Set.of(SigningTerminalOutcome.values()), Set.of(
                SigningTerminalOutcome.SUCCESS,
                SigningTerminalOutcome.FAILURE,
                SigningTerminalOutcome.OUTCOME_UNCERTAIN));
        shouldEqual(SigningTerminalOutcome.SUCCESS.wireToken(), "SUCCESS");
        shouldEqual(SigningTerminalOutcome.FAILURE.wireToken(), "FAILURE");
        shouldEqual(SigningTerminalOutcome.OUTCOME_UNCERTAIN.wireToken(), "OUTCOME_UNCERTAIN");
        shouldEqual(SigningTerminalOutcome.findByWireToken("SUCCESS"),
                Optional.of(SigningTerminalOutcome.SUCCESS));
        shouldEqual(SigningTerminalOutcome.findByWireToken("FAILURE"),
                Optional.of(SigningTerminalOutcome.FAILURE));
        shouldEqual(SigningTerminalOutcome.findByWireToken("OUTCOME_UNCERTAIN"),
                Optional.of(SigningTerminalOutcome.OUTCOME_UNCERTAIN));
        shouldEqual(SigningTerminalOutcome.findByWireToken("success"), Optional.empty());
        shouldEqual(SigningTerminalOutcome.findByWireToken("failure"), Optional.empty());
        shouldEqual(SigningTerminalOutcome.findByWireToken("outcome_uncertain"), Optional.empty());
        shouldEqual(SigningTerminalOutcome.findByWireToken(" SUCCESS"), Optional.empty());
        shouldEqual(SigningTerminalOutcome.findByWireToken("FAILURE "), Optional.empty());
        shouldEqual(SigningTerminalOutcome.findByWireToken(" OUTCOME_UNCERTAIN "), Optional.empty());
        shouldEqual(SigningTerminalOutcome.findByWireToken("UNCERTAIN"), Optional.empty());
        shouldEqual(SigningTerminalOutcome.findByWireToken(null), Optional.empty());
    }
}
