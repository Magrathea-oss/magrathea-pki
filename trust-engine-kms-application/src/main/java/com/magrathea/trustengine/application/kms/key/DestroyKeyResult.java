package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.time.Instant;

public record DestroyKeyResult(
        KeyHandle keyHandle,
        DestructionOperationId operationId,
        Instant completedAt,
        String assuranceScope) {
}
