package com.magrathea.trustengine.kms.key.importing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;

public sealed interface KeyImportResult {
    record Success(KeyHandle keyHandle, KeyMetadata keyMetadata) implements KeyImportResult {}
    record Failure(KeyImportError error) implements KeyImportResult {}
}
