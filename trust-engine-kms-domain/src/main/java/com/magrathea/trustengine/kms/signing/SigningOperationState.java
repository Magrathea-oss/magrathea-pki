package com.magrathea.trustengine.kms.signing;

public record SigningOperationState(
        SigningRequestBinding binding,
        SigningOperationPhase phase,
        SigningTerminalResult terminalResult) {

    public SigningOperationState {
        boolean resultRequired = phase == SigningOperationPhase.TERMINAL_RESULT_COMMITTED
                || phase == SigningOperationPhase.TERMINAL_AUDIT_COMMITTED;
        if (binding == null
                || phase == null
                || resultRequired != (terminalResult != null)) {
            throw new InvalidSigningOperationTransitionException();
        }
    }

    public static SigningOperationState reserved(SigningRequestBinding binding) {
        return new SigningOperationState(binding, SigningOperationPhase.RESERVED, null);
    }

    public SigningOperationState commitIntent() {
        requirePhase(SigningOperationPhase.RESERVED);
        return new SigningOperationState(
                binding,
                SigningOperationPhase.INTENT_COMMITTED,
                null);
    }

    public SigningOperationState commitTerminalResult(SigningTerminalResult result) {
        requirePhase(SigningOperationPhase.INTENT_COMMITTED);
        if (result == null) {
            throw new InvalidSigningOperationTransitionException();
        }
        return new SigningOperationState(
                binding,
                SigningOperationPhase.TERMINAL_RESULT_COMMITTED,
                result);
    }

    public SigningOperationState commitTerminalAudit() {
        requirePhase(SigningOperationPhase.TERMINAL_RESULT_COMMITTED);
        return new SigningOperationState(
                binding,
                SigningOperationPhase.TERMINAL_AUDIT_COMMITTED,
                terminalResult);
    }

    public boolean releaseEligible() {
        return phase == SigningOperationPhase.TERMINAL_AUDIT_COMMITTED
                && terminalResult != null;
    }

    private void requirePhase(SigningOperationPhase requiredPhase) {
        if (phase != requiredPhase) {
            throw new InvalidSigningOperationTransitionException();
        }
    }
}
