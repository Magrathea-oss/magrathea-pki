package com.magrathea.trustengine.application.kms.key;

/** Injected process-stop seam; production wiring uses {@link #NONE}. */
@FunctionalInterface
public interface AuditedSigningCheckpointPort {
    AuditedSigningCheckpointPort NONE = checkpoint -> { };

    void reached(AuditedSigningCheckpoint checkpoint);
}
