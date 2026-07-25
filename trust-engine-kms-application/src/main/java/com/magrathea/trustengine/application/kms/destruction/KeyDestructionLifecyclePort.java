package com.magrathea.trustengine.application.kms.destruction;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import java.time.Instant;
import java.util.Optional;
/** Durable provider-neutral lifecycle journal boundary for terminal key destruction. */
public interface KeyDestructionLifecyclePort {
    KeyMetadata appendDestroyingIntent(
            KeyHandle keyHandle,
            DestructionOperationId operationId,
            String callerIdentity,
            Instant requestedAt);

    KeyDestructionTombstone appendDestroyedTombstone(
            KeyHandle keyHandle,
            DestructionOperationId operationId,
            String callerIdentity,
            Instant requestedAt,
            Instant completedAt,
            KeyMaterialDestructionReceipt receipt);

    Optional<KeyDestructionTombstone> findTombstone(KeyHandle keyHandle);

    Optional<KeyDestructionTombstone> findTombstoneByOperationId(
            DestructionOperationId operationId);

    Optional<KeyDestructionRecoveryState> findDestructionRecovery(KeyHandle keyHandle);
}
