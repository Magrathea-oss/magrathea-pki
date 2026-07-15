package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningAuditEventPhase;
import com.magrathea.trustengine.kms.signing.SigningAuditEventType;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;

import java.util.Optional;
import java.util.Set;

public class SigningAuditEventTypeSpec extends SigningAuditEventTypeSpecSupport {
    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-002/006/007/008 — features/kms/key-audit.feature.
     */
    public void it_defines_the_complete_audited_signing_event_vocabulary_and_semantic_mapping() {
        shouldBeAnEnum();

        shouldEqual(Set.of(SigningAuditEventType.values()), Set.of(
                SigningAuditEventType.KEY_SIGNING_INTENT,
                SigningAuditEventType.KEY_USED_FOR_SIGN,
                SigningAuditEventType.KEY_SIGNING_FAILED,
                SigningAuditEventType.KEY_SIGNING_OUTCOME_UNCERTAIN));

        assertEvent(
                SigningAuditEventType.KEY_SIGNING_INTENT,
                "KEY_SIGNING_INTENT",
                SigningAuditEventPhase.INTENT,
                Optional.empty());
        assertEvent(
                SigningAuditEventType.KEY_USED_FOR_SIGN,
                "KEY_USED_FOR_SIGN",
                SigningAuditEventPhase.TERMINAL,
                Optional.of(SigningTerminalOutcome.SUCCESS));
        assertEvent(
                SigningAuditEventType.KEY_SIGNING_FAILED,
                "KEY_SIGNING_FAILED",
                SigningAuditEventPhase.TERMINAL,
                Optional.of(SigningTerminalOutcome.FAILURE));
        assertEvent(
                SigningAuditEventType.KEY_SIGNING_OUTCOME_UNCERTAIN,
                "KEY_SIGNING_OUTCOME_UNCERTAIN",
                SigningAuditEventPhase.TERMINAL,
                Optional.of(SigningTerminalOutcome.OUTCOME_UNCERTAIN));

        shouldEqual(SigningAuditEventType.findByWireToken("key_signing_intent"), Optional.empty());
        shouldEqual(SigningAuditEventType.findByWireToken(" KEY_USED_FOR_SIGN"), Optional.empty());
        shouldEqual(SigningAuditEventType.findByWireToken("KEY_SIGNING_FAILED "), Optional.empty());
        shouldEqual(SigningAuditEventType.findByWireToken("SIGNING_OUTCOME_UNCERTAIN"), Optional.empty());
        shouldEqual(SigningAuditEventType.findByWireToken(null), Optional.empty());
    }

    private void assertEvent(
            SigningAuditEventType eventType,
            String wireToken,
            SigningAuditEventPhase phase,
            Optional<SigningTerminalOutcome> terminalOutcome) {
        shouldEqual(eventType.wireToken(), wireToken);
        shouldEqual(SigningAuditEventType.findByWireToken(wireToken), Optional.of(eventType));
        shouldEqual(eventType.phase(), phase);
        shouldEqual(eventType.terminalOutcome(), terminalOutcome);
    }
}
