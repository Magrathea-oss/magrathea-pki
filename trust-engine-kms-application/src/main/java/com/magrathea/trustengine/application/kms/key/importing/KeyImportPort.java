package com.magrathea.trustengine.application.kms.key.importing;

/**
 * Inbound application port for importing asymmetric private keys into KMS custody.
 *
 * <p>The application use case coordinates parsing, custody persistence, and audit recording.
 *
 * <p>Traceability: UC-KMS-KEY-IMPORT; feature {@code features/kms/key-import.feature}.
 */
public interface KeyImportPort {
    ImportKeyResult importKey(ImportKeyCommand command, String callerIdentity);
}
