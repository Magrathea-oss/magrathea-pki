package com.magrathea.trustengine.application.kms.signing;

/** Injected process-stop seam; production wiring uses {@link #NONE}. */
@FunctionalInterface
public interface AuditedSigningCheckpointPort {
    AuditedSigningCheckpointPort NONE = checkpoint -> { };

    void reached(AuditedSigningCheckpoint checkpoint);
}
