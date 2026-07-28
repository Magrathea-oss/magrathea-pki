package com.magrathea.trustengine.x509.ca.hierarchy;

import java.util.List;
import java.util.Optional;

public interface CaHierarchyRepository {
    void store(CaEntry entry);
    Optional<CaEntry> findByIdentity(CaIdentity identity);
    List<CaEntry> findAll();
    List<CaEntry> findRootCAs();
    List<CaEntry> findIntermediateCAs();
    CaHierarchy getHierarchy();
}
