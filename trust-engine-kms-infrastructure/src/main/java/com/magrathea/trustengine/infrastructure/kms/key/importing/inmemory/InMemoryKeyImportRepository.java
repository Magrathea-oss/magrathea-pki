package com.magrathea.trustengine.infrastructure.kms.key.importing.inmemory;

import com.magrathea.trustengine.application.kms.key.importing.KeyImportRepository;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;

import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * In-memory implementation of {@link KeyImportRepository}.
 *
 * <p>Stores imported key metadata and material indexed by {@link KeyHandle}.
 * Generates UUID-based opaque handles for each imported key.
 * This adapter is suitable for testing, development, and single-node deployments
 * where persistent storage is not required.
 *
 * <p>Traceability: UC-KMS-KEY-IMPORT; feature {@code features/kms/key-import.feature};
 * ARC42 requirements appendix, REQ-KMS-KEY-IMPORT-001 through REQ-KMS-KEY-IMPORT-006.
 */
public final class InMemoryKeyImportRepository implements KeyImportRepository {

    private final Map<KeyHandle, KeyMetadata> metadataStore = new HashMap<>();
    private final Map<KeyHandle, byte[]> materialStore = new HashMap<>();

    @Override
    public KeyHandle store(KeyMetadata keyMetadata, byte[] keyMaterial) {
        Objects.requireNonNull(keyMetadata, "keyMetadata");
        Objects.requireNonNull(keyMaterial, "keyMaterial");

        KeyHandle keyHandle = new KeyHandle(UUID.randomUUID().toString());
        metadataStore.put(keyHandle, keyMetadata);
        materialStore.put(keyHandle, keyMaterial.clone());
        return keyHandle;
    }

    @Override
    public Optional<KeyMetadata> findByHandle(KeyHandle keyHandle) {
        Objects.requireNonNull(keyHandle, "keyHandle");
        return Optional.ofNullable(metadataStore.get(keyHandle));
    }

    /**
     * Clears all stored metadata and material. Used for test reset.
     */
    public void clear() {
        metadataStore.clear();
        materialStore.clear();
    }
}
