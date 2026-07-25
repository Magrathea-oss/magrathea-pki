package com.magrathea.trustengine.application.kms.audit;

public interface KeyAuditPort {
    void record(KeyAuditEvent event);
}
