package com.magrathea.trustengine.infrastructure.kms.lifecycle;

import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionTombstone;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import java.time.Instant;

/**
 * A single committed entry in the custody recovery index journal.
 * <p>
 * Entries are append-only and may represent live key material, a destroying intent,
 * or a destroyed tombstone.
 */
record RecoveryIndexEntry(
        long sequence,
        RecoveredCustodiedKey recovered,
        byte[] materialDigest,
        MaterialKind materialKind,
        byte[] nonceFixedField,
        long initialNextCounter,
        short schemaVersion,
        DestructionOperationId operationId,
        String callerIdentity,
        Instant requestedAt,
        KeyLifecycleState priorState,
        KeyDestructionTombstone tombstone) {

    RecoveryIndexEntry {
        materialDigest = materialDigest.clone();
        nonceFixedField = nonceFixedField.clone();
    }

    @Override
    public byte[] materialDigest() {
        return materialDigest.clone();
    }

    @Override
    public byte[] nonceFixedField() {
        return nonceFixedField.clone();
    }

    static RecoveryIndexEntry live(
            long sequence,
            RecoveredCustodiedKey recovered,
            byte[] materialDigest,
            MaterialKind materialKind,
            byte[] nonceFixedField,
            long initialNextCounter,
            short schemaVersion) {
        return new RecoveryIndexEntry(
                sequence,
                recovered,
                materialDigest,
                materialKind,
                nonceFixedField,
                initialNextCounter,
                schemaVersion,
                null,
                null,
                null,
                null,
                null);
    }

    static RecoveryIndexEntry intent(
            long sequence,
            RecoveredCustodiedKey recovered,
            byte[] materialDigest,
            MaterialKind materialKind,
            byte[] nonceFixedField,
            long initialNextCounter,
            short schemaVersion,
            DestructionOperationId operationId,
            String callerIdentity,
            Instant requestedAt,
            KeyLifecycleState priorState) {
        return new RecoveryIndexEntry(
                sequence,
                recovered,
                materialDigest,
                materialKind,
                nonceFixedField,
                initialNextCounter,
                schemaVersion,
                operationId,
                callerIdentity,
                requestedAt,
                priorState,
                null);
    }

    static RecoveryIndexEntry tombstone(
            long sequence,
            KeyDestructionTombstone tombstone,
            MaterialKind materialKind,
            short schemaVersion) {
        return new RecoveryIndexEntry(
                sequence,
                new RecoveredCustodiedKey(
                        tombstone.keyHandle(), new byte[0], tombstone.metadata()),
                new byte[0],
                materialKind,
                new byte[0],
                0L,
                schemaVersion,
                tombstone.operationId(),
                tombstone.callerIdentity(),
                tombstone.requestedAt(),
                tombstone.priorState(),
                tombstone);
    }
}
