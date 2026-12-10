package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.InvalidSigningOperationTransitionException;
import com.magrathea.trustengine.kms.signing.SigningFailureCode;
import com.magrathea.trustengine.kms.signing.SigningFailureResult;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningOperationPhase;
import com.magrathea.trustengine.kms.signing.SigningOperationState;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;

import java.util.Set;

public class SigningOperationStateSpec extends SigningOperationStateSpecSupport {
    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-002/006/007/008 — features/kms/key-audit.feature.
     */
    public void it_releases_an_exact_terminal_result_only_after_the_strict_protocol_is_complete() {
        SigningRequestBinding binding = requestBinding();
        SigningTerminalResult result = new SigningFailureResult(
                SigningFailureCode.SIGNING_PROVIDER_FAILURE);
        SigningTerminalResult replacement = new SigningUncertainResult();
        SigningTerminalResult terminalResult = null;

        shouldEqual(Set.of(SigningOperationPhase.values()), Set.of(
                SigningOperationPhase.RESERVED,
                SigningOperationPhase.INTENT_COMMITTED,
                SigningOperationPhase.TERMINAL_RESULT_COMMITTED,
                SigningOperationPhase.TERMINAL_AUDIT_COMMITTED));
        shouldBeARecord();
        beConstructedWith(binding, SigningOperationPhase.RESERVED, terminalResult);
        binding().shouldReturn(binding);
        phase().shouldReturn(SigningOperationPhase.RESERVED);
        terminalResult().shouldReturn(terminalResult);

        SigningOperationState reserved = SigningOperationState.reserved(binding);
        assertState(reserved, binding, SigningOperationPhase.RESERVED, null, false);

        SigningOperationState intentCommitted = reserved.commitIntent();
        assertState(intentCommitted, binding, SigningOperationPhase.INTENT_COMMITTED, null, false);
        assertState(reserved, binding, SigningOperationPhase.RESERVED, null, false);

        SigningOperationState resultCommitted = intentCommitted.commitTerminalResult(result);
        assertState(
                resultCommitted,
                binding,
                SigningOperationPhase.TERMINAL_RESULT_COMMITTED,
                result,
                false);
        assertState(intentCommitted, binding, SigningOperationPhase.INTENT_COMMITTED, null, false);

        SigningOperationState auditCommitted = resultCommitted.commitTerminalAudit();
        assertState(
                auditCommitted,
                binding,
                SigningOperationPhase.TERMINAL_AUDIT_COMMITTED,
                result,
                true);
        assertState(
                resultCommitted,
                binding,
                SigningOperationPhase.TERMINAL_RESULT_COMMITTED,
                result,
                false);

        assertInvalidTransition(() -> reserved.commitIntent().commitIntent());
        assertInvalidTransition(() -> reserved.commitTerminalResult(result));
        assertInvalidTransition(reserved::commitTerminalAudit);
        assertInvalidTransition(intentCommitted::commitIntent);
        assertInvalidTransition(intentCommitted::commitTerminalAudit);
        assertInvalidTransition(() -> intentCommitted.commitTerminalResult(null));
        assertInvalidTransition(() -> resultCommitted.commitIntent());
        assertInvalidTransition(() -> resultCommitted.commitTerminalResult(replacement));
        assertInvalidTransition(auditCommitted::commitIntent);
        assertInvalidTransition(() -> auditCommitted.commitTerminalResult(replacement));
        assertInvalidTransition(auditCommitted::commitTerminalAudit);

        assertInvalidTransition(() -> new SigningOperationState(
                null, SigningOperationPhase.RESERVED, null));
        assertInvalidTransition(() -> new SigningOperationState(binding, null, null));
        assertInvalidTransition(() -> new SigningOperationState(
                binding, SigningOperationPhase.RESERVED, result));
        assertInvalidTransition(() -> new SigningOperationState(
                binding, SigningOperationPhase.INTENT_COMMITTED, result));
        assertInvalidTransition(() -> new SigningOperationState(
                binding, SigningOperationPhase.TERMINAL_RESULT_COMMITTED, null));
        assertInvalidTransition(() -> new SigningOperationState(
                binding, SigningOperationPhase.TERMINAL_AUDIT_COMMITTED, null));
    }

    private void assertState(
            SigningOperationState state,
            SigningRequestBinding exactBinding,
            SigningOperationPhase phase,
            SigningTerminalResult exactResult,
            boolean releaseEligible) {
        shouldEqual(state.binding() == exactBinding, true);
        shouldEqual(state.phase(), phase);
        shouldEqual(state.terminalResult() == exactResult, true);
        shouldEqual(state.releaseEligible(), releaseEligible);
    }

    private void assertInvalidTransition(Runnable transition) {
        try {
            transition.run();
            throw new AssertionError("Expected an invalid signing operation transition");
        } catch (InvalidSigningOperationTransitionException invalidTransition) {
            shouldEqual(invalidTransition.code(), "INVALID_SIGNING_OPERATION_TRANSITION");
            shouldEqual(invalidTransition.getMessage(), "Signing operation transition is invalid");
        }
    }

    private SigningRequestBinding requestBinding() {
        return new SigningRequestBinding(
                new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ"),
                "certificate-service",
                new KeyHandle("KH-001"),
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                new SigningRequestFingerprint(0L, 0L, 0L, 0L));
    }
}
