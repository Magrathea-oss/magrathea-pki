package com.magrathea.trustengine.application.kms.key.importing;

import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.audit.KeyAuditPort;
import com.magrathea.trustengine.kms.key.importing.KeyImportError;
import com.magrathea.trustengine.kms.key.importing.KeyImportRequest;
import com.magrathea.trustengine.kms.key.importing.KeyImportResult;
import com.magrathea.trustengine.kms.key.importing.KeyImportService;

import java.time.Instant;
import java.util.Objects;

/**
 * Application use case that delegates key import to the domain
 * {@link KeyImportService} and records audit events on success.
 *
 * <p>Translates the application-layer {@link ImportKeyCommand} into the domain
 * {@link KeyImportRequest}, invokes the domain service, and maps the domain
 * {@link KeyImportResult} to the application {@link ImportKeyResult}.
 *
 * <p>On successful import, records a {@code KEY_IMPORTED} audit event via
 * the {@link KeyAuditPort}. On failure, no audit event is recorded.
 *
 * <p>This use case owns no domain rules — it extracts, delegates, maps, and records.
 *
 * <p>Traceability: UC-KMS-KEY-IMPORT; feature {@code features/kms/key-import.feature}.
 */
public final class ImportKeyUseCase implements KeyImportPort {

    private final KeyImportService keyImportService;
    private final KeyAuditPort auditPort;

    public ImportKeyUseCase(KeyImportService keyImportService, KeyAuditPort auditPort) {
        this.keyImportService = Objects.requireNonNull(keyImportService, "keyImportService");
        this.auditPort = Objects.requireNonNull(auditPort, "auditPort");
    }

    @Override
    public ImportKeyResult importKey(ImportKeyCommand command, String callerIdentity) {
        Objects.requireNonNull(command, "command");
        Objects.requireNonNull(callerIdentity, "callerIdentity");

        // Translate application command to domain request
        KeyImportRequest request = new KeyImportRequest(
                command.keyMaterial(),
                command.label(),
                command.usages());

        // Delegate to domain service
        KeyImportResult domainResult = keyImportService.importKey(request, callerIdentity);

        // Map domain result to application result and record audit on success
        return switch (domainResult) {
            case KeyImportResult.Success s -> {
                // Record KEY_IMPORTED audit event
                KeyAuditEvent auditEvent = new KeyAuditEvent(
                        KeyAuditEventType.KEY_IMPORTED,
                        s.keyHandle(),
                        callerIdentity,
                        Instant.now());
                auditPort.record(auditEvent);
                yield new ImportKeyResult.Success(s.keyHandle(), s.keyMetadata());
            }
            case KeyImportResult.Failure f -> new ImportKeyResult.Failure(f.error());
        };
    }
}
