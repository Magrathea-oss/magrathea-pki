package com.magrathea.trustengine.application.kms.key.importing;

/**
 * Inbound application port for importing asymmetric private keys into KMS custody.
 *
 * <p>Implementations delegate to the domain {@code KeyImportService} after
 * constructing the required domain primitives from the application command.
 *
 * <p>Traceability: UC-KMS-KEY-IMPORT; feature {@code features/kms/key-import.feature}.
 */
public interface KeyImportPort {
    ImportKeyResult importKey(ImportKeyCommand command, String callerIdentity);
}
