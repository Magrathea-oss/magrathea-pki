package com.magrathea.trustengine.application.kms.key.importing;

import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.audit.KeyAuditPort;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import java.time.Instant;
import java.util.Objects;

/**
 * Imports parsed key material into custody and records its successful audit event.
 *
 * <p>Traceability: UC-KMS-KEY-IMPORT; {@code features/kms/key-import.feature};
 * ARC42 requirements appendix A.6, REQ-KMS-KEY-IMPORT-003 through -005.</p>
 */
public final class ImportKeyUseCase implements KeyImportPort {
    private final KeyImportParserPort parser;
    private final KeyImportRepository repository;
    private final KeyAuditPort auditPort;

    public ImportKeyUseCase(
            KeyImportParserPort parser, KeyImportRepository repository, KeyAuditPort auditPort) {
        this.parser = Objects.requireNonNull(parser, "parser");
        this.repository = Objects.requireNonNull(repository, "repository");
        this.auditPort = Objects.requireNonNull(auditPort, "auditPort");
    }

    @Override
    public ImportKeyResult importKey(ImportKeyCommand command, String callerIdentity) {
        Objects.requireNonNull(command, "command");
        if (callerIdentity == null || callerIdentity.isBlank()) {
            throw new IllegalArgumentException("callerIdentity must be non-blank");
        }
        byte[] keyMaterial = command.keyMaterial();
        if (keyMaterial.length < 8) {
            return malformedStructure("Invalid PKCS#8 structure");
        }

        return switch (parser.parse(keyMaterial)) {
            case KeyImportParseResult.Success parsed -> importParsedKey(command, callerIdentity, keyMaterial, parsed);
            case KeyImportParseResult.Failure failure -> new ImportKeyResult.Failure(failure.error());
        };
    }

    private ImportKeyResult importParsedKey(
            ImportKeyCommand command,
            String callerIdentity,
            byte[] keyMaterial,
            KeyImportParseResult.Success parsed) {
        KeyMetadata metadata = new KeyMetadata(
                parsed.algorithm(), command.usages(), command.label(),
                KeyLifecycleState.ENABLED, KeyOrigin.IMPORTED, Instant.now());
        KeyHandle keyHandle = repository.store(metadata, keyMaterial);
        auditPort.record(new KeyAuditEvent(
                KeyAuditEventType.KEY_IMPORTED, keyHandle, callerIdentity, Instant.now()));
        return new ImportKeyResult.Success(keyHandle, metadata);
    }

    private ImportKeyResult malformedStructure(String detail) {
        return new ImportKeyResult.Failure(new KeyImportError.MalformedKeyStructure(detail));
    }
}
