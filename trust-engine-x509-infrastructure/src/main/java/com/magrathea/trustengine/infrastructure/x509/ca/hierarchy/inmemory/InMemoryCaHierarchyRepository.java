package com.magrathea.trustengine.infrastructure.x509.ca.hierarchy.inmemory;

import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchy;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyRepository;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * In-memory implementation of {@link CaHierarchyRepository}.
 *
 * <p>Stores CA entries in a flat map indexed by identity, with separate
 * root/intermediate views. Insertion order is retained so hierarchy queries are
 * deterministic. This adapter is suitable for testing, development, and
 * single-node deployments where persistent storage is not required.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-001 through REQ-X509-CA-HIERARCHY-008.
 */
public final class InMemoryCaHierarchyRepository implements CaHierarchyRepository {

    private final Map<CaIdentity, CaEntry> store = new LinkedHashMap<>();

    @Override
    public void store(CaEntry entry) {
        Objects.requireNonNull(entry, "entry must not be null");
        store.put(entry.identity(), entry);
    }

    @Override
    public Optional<CaEntry> findByIdentity(CaIdentity identity) {
        Objects.requireNonNull(identity, "identity must not be null");
        CaEntry found = store.get(identity);
        return Optional.ofNullable(found);
    }

    @Override
    public List<CaEntry> findAll() {
        return List.copyOf(store.values());
    }

    @Override
    public List<CaEntry> findRootCAs() {
        List<CaEntry> roots = new ArrayList<>();
        for (CaEntry entry : store.values()) {
            if (entry.identity().type() == CaType.ROOT) {
                roots.add(entry);
            }
        }
        return List.copyOf(roots);
    }

    @Override
    public List<CaEntry> findIntermediateCAs() {
        List<CaEntry> intermediates = new ArrayList<>();
        for (CaEntry entry : store.values()) {
            if (entry.identity().type() == CaType.INTERMEDIATE) {
                intermediates.add(entry);
            }
        }
        return List.copyOf(intermediates);
    }

    @Override
    public CaHierarchy getHierarchy() {
        List<CaEntry> roots = findRootCAs();
        List<CaEntry> intermediates = findIntermediateCAs();
        return new CaHierarchy(roots, intermediates);
    }

    /**
     * Clears all stored entries. Used for test reset between scenarios.
     */
    public void clear() {
        store.clear();
    }
}
