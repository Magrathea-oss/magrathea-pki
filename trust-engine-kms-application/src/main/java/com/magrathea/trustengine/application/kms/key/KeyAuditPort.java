package com.magrathea.trustengine.application.kms.key;

public interface KeyAuditPort {
    void record(KeyAuditEvent event);
}
