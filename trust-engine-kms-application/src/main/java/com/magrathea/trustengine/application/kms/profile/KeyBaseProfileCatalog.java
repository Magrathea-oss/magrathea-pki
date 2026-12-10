package com.magrathea.trustengine.application.kms.profile;

import java.util.List;
import java.util.Optional;

/** Read boundary for already admitted deployment configuration. */
public interface KeyBaseProfileCatalog {
    List<KeyBaseProfile> list();

    Optional<KeyBaseProfile> find(KeyBaseProfileRevision revision);
}
