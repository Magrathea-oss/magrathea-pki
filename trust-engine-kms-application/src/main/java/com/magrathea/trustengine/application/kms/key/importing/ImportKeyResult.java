package com.magrathea.trustengine.application.kms.key.importing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;

/**
 * Sealed result type for key import operations.
 *
 * <p>{@code Success} carries the opaque {@link KeyHandle} and the full
 * {@link KeyMetadata} assigned to the imported key.
 * <p>{@code Failure} carries a typed {@link KeyImportError} describing why
 * the import was rejected.
 *
 * <p>Traceability: UC-KMS-KEY-IMPORT; feature {@code features/kms/key-import.feature}; ARC42 requirements appendix A.6.
 */
public sealed interface ImportKeyResult {
    record Success(KeyHandle keyHandle, KeyMetadata keyMetadata) implements ImportKeyResult {}
    record Failure(KeyImportError error) implements ImportKeyResult {}
}
