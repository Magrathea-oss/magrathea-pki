package com.magrathea.trustengine.kms.key.importing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;

import java.time.Instant;
import java.util.UUID;

public final class KeyImportService {
    private final KeyImportRepository repository;

    public KeyImportService(KeyImportRepository repository) {
        if (repository == null) {
            throw new IllegalArgumentException("repository must not be null");
        }
        this.repository = repository;
    }

    public KeyImportResult importKey(KeyImportRequest request, String callerIdentity) {
        if (request == null) {
            throw new IllegalArgumentException("request must not be null");
        }
        if (callerIdentity == null || callerIdentity.isBlank()) {
            throw new IllegalArgumentException("callerIdentity must be non-blank");
        }

        // Validate key material structure
        if (!isValidStructure(request.keyMaterial())) {
            return new KeyImportResult.Failure(
                    new KeyImportError.MalformedKeyStructure("Invalid PKCS#8 structure"));
        }

        // Detect algorithm from key material
        KmsKeyAlgorithm algorithm = detectAlgorithm(request.keyMaterial());
        if (algorithm == null) {
            return new KeyImportResult.Failure(
                    new KeyImportError.UnsupportedKeyAlgorithm("Unknown algorithm"));
        }

        // Create metadata with ENABLED state and IMPORTED origin
        KeyMetadata metadata = new KeyMetadata(
                algorithm,
                request.usages(),
                request.label(),
                KeyLifecycleState.ENABLED,
                KeyOrigin.IMPORTED,
                Instant.now());

        // Store in repository
        KeyHandle keyHandle = repository.store(metadata, request.keyMaterial());

        return new KeyImportResult.Success(keyHandle, metadata);
    }

    private boolean isValidStructure(byte[] keyMaterial) {
        // Pure domain validation: non-null, non-empty, at least 8 bytes for PKCS#8 header
        return keyMaterial != null
                && keyMaterial.length >= 8;
    }

    private KmsKeyAlgorithm detectAlgorithm(byte[] keyMaterial) {
        // Domain-level algorithm detection placeholder.
        // Actual PKCS#8 OID parsing is delegated to infrastructure via the parser port.
        // For now, return null to indicate "not detected" — the caller must provide
        // the algorithm via a parser or the request itself.
        return null;
    }

    public KeyImportAuditEvent recordAuditEvent(
            KeyHandle keyHandle, String callerIdentity) {
        if (keyHandle == null) {
            throw new IllegalArgumentException("keyHandle must not be null");
        }
        if (callerIdentity == null || callerIdentity.isBlank()) {
            throw new IllegalArgumentException("callerIdentity must be non-blank");
        }
        return new KeyImportAuditEvent(keyHandle, callerIdentity, Instant.now());
    }
}
