package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileEvidencePort;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileException;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileRevision;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import java.util.Objects;
import java.util.Optional;

/** Joins usable custody metadata to its immutable generation provenance. */
public final class ReadKeyBaseProfileMetadataUseCase {
    private final KeyClientAccessUseCase keys;
    private final KeyBaseProfileEvidencePort evidence;

    public ReadKeyBaseProfileMetadataUseCase(KeyClientAccessUseCase keys, KeyBaseProfileEvidencePort evidence) {
        this.keys = Objects.requireNonNull(keys, "keys");
        this.evidence = Objects.requireNonNull(evidence, "evidence");
    }

    public ProfiledKeyMetadata read(KeyHandle handle) {
        var visible = readVisibleKey(handle);
        var revision = visible.profileRevision()
                .orElseThrow(() -> new KeyBaseProfileException(KeyBaseProfileException.Reason.EVIDENCE_UNAVAILABLE));
        return new ProfiledKeyMetadata(handle, visible.metadata(), revision);
    }

    public VisibleKeyMetadata readVisibleKey(KeyHandle handle) {
        var metadata = keys.readMetadata(handle);
        return new VisibleKeyMetadata(metadata, evidence.revisionOf(handle));
    }

    public record VisibleKeyMetadata(KeyMetadata metadata, Optional<KeyBaseProfileRevision> profileRevision) {
    }

    public record ProfiledKeyMetadata(KeyHandle keyHandle, KeyMetadata metadata, KeyBaseProfileRevision profileRevision) {
    }
}
