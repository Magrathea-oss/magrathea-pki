package com.magrathea.trustengine.infrastructure.kms.profile;

import com.magrathea.trustengine.application.kms.profile.KeyBaseProfile;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileCatalog;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileRevision;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

/** Immutable startup catalog that admits complete profiles before making any revision available. */
public final class SnakeYamlKeyBaseProfileCatalog implements KeyBaseProfileCatalog {
    private final Map<KeyBaseProfileRevision, KeyBaseProfile> profiles;

    public SnakeYamlKeyBaseProfileCatalog(Collection<byte[]> approvedDocuments) {
        profiles = approvedDocuments.stream().map(byte[]::clone).map(KeyBaseProfileYaml::decode)
                .collect(Collectors.toUnmodifiableMap(KeyBaseProfile::revision, Function.identity(), (left, right) -> left));
    }

    @Override
    public List<KeyBaseProfile> list() {
        return List.copyOf(profiles.values());
    }

    @Override
    public Optional<KeyBaseProfile> find(KeyBaseProfileRevision revision) {
        return Optional.ofNullable(profiles.get(revision));
    }
}
