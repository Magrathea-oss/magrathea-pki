package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.InvalidSigningAuditEventIdException;
import com.magrathea.trustengine.kms.signing.SigningAuditEventId;
import com.magrathea.trustengine.kms.signing.SigningAuditEventPhase;
import com.magrathea.trustengine.kms.signing.SigningOperationId;

import java.util.Optional;
import java.util.Set;

public class SigningAuditEventIdSpec extends SigningAuditEventIdSpecSupport {
    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-002/006/007/008 — features/kms/key-audit.feature.
     */
    public void it_composes_the_exact_operation_and_audit_phase_as_a_stable_event_identity() {
        shouldEqual(Set.of(SigningAuditEventPhase.values()), Set.of(
                SigningAuditEventPhase.INTENT,
                SigningAuditEventPhase.TERMINAL));
        shouldEqual(SigningAuditEventPhase.INTENT.wireToken(), "INTENT");
        shouldEqual(SigningAuditEventPhase.TERMINAL.wireToken(), "TERMINAL");
        shouldEqual(SigningAuditEventPhase.findByWireToken("INTENT"),
                Optional.of(SigningAuditEventPhase.INTENT));
        shouldEqual(SigningAuditEventPhase.findByWireToken("TERMINAL"),
                Optional.of(SigningAuditEventPhase.TERMINAL));
        shouldEqual(SigningAuditEventPhase.findByWireToken("intent"), Optional.empty());
        shouldEqual(SigningAuditEventPhase.findByWireToken("terminal"), Optional.empty());
        shouldEqual(SigningAuditEventPhase.findByWireToken(" INTENT"), Optional.empty());
        shouldEqual(SigningAuditEventPhase.findByWireToken("TERMINAL "), Optional.empty());
        shouldEqual(SigningAuditEventPhase.findByWireToken(null), Optional.empty());

        SigningOperationId operationId = new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ");
        SigningOperationId otherOperationId = new SigningOperationId("c2lnbmluZy1vcC0wMDAwMg");

        shouldBeARecord();
        beConstructedWith(operationId, SigningAuditEventPhase.INTENT);
        operationId().shouldReturn(operationId);
        phase().shouldReturn(SigningAuditEventPhase.INTENT);

        SigningAuditEventId intentId =
                new SigningAuditEventId(operationId, SigningAuditEventPhase.INTENT);
        SigningAuditEventId replayedIntentId =
                new SigningAuditEventId(operationId, SigningAuditEventPhase.INTENT);
        SigningAuditEventId terminalId =
                new SigningAuditEventId(operationId, SigningAuditEventPhase.TERMINAL);

        shouldEqual(intentId, replayedIntentId);
        shouldEqual(intentId.hashCode(), replayedIntentId.hashCode());
        shouldEqual(intentId.equals(terminalId), false);
        shouldEqual(intentId.equals(
                new SigningAuditEventId(otherOperationId, SigningAuditEventPhase.INTENT)), false);

        assertInvalidIdentity(null, SigningAuditEventPhase.INTENT, operationId.token());
        assertInvalidIdentity(operationId, null, operationId.token());
    }

    private void assertInvalidIdentity(
            SigningOperationId operationId,
            SigningAuditEventPhase phase,
            String sensitiveToken) {
        try {
            new SigningAuditEventId(operationId, phase);
            throw new AssertionError("Expected an invalid signing audit event identity to be rejected");
        } catch (InvalidSigningAuditEventIdException invalidIdentity) {
            shouldEqual(invalidIdentity.code(), "INVALID_SIGNING_AUDIT_EVENT_ID");
            shouldEqual(
                    invalidIdentity.getMessage(),
                    "SigningAuditEventId requires a non-null operationId and phase");
            shouldEqual(invalidIdentity.getMessage().contains(sensitiveToken), false);
        }
    }
}
