package com.magrathea.trustengine.kms.signing;

public record SigningAuditEventId(SigningOperationId operationId, SigningAuditEventPhase phase) {
    public SigningAuditEventId {
        if (operationId == null || phase == null) {
            throw new InvalidSigningAuditEventIdException();
        }
    }
}
