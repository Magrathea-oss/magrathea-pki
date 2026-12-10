package com.magrathea.trustengine.infrastructure.x509.ca.hierarchy.inmemory;

import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchy;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CaEntryBySubjectQueryPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CaHierarchyEntryRepositoryPort;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CaHierarchyProjectionQueryPort;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import reactor.core.publisher.Mono;

/**
 * In-memory adapter for the application-owned CA hierarchy persistence and query ports.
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
public final class InMemoryCaHierarchyRepository
        implements CaHierarchyProjectionQueryPort, CaEntryBySubjectQueryPort,
        CaHierarchyEntryRepositoryPort {

    private final Map<CaIdentity, CaEntry> store = new LinkedHashMap<>();

    private void storeEntry(CaEntry entry) {
        Objects.requireNonNull(entry, "entry must not be null");
        store.put(entry.identity(), entry);
    }

    private Optional<CaEntry> findEntryByIdentity(CaIdentity identity) {
        Objects.requireNonNull(identity, "identity must not be null");
        return Optional.ofNullable(store.get(identity));
    }

    @Override
    public Mono<CaEntry> findBySubject(String subject) {
        Objects.requireNonNull(subject, "subject must not be null");
        return Mono.defer(() -> Mono.justOrEmpty(store.values().stream()
                .filter(entry -> entry.identity().subject().equals(subject))
                .findFirst()));
    }

    @Override
    public Mono<Void> save(CaEntry entry) {
        return Mono.fromRunnable(() -> storeEntry(entry));
    }

    @Override
    public Mono<CaEntry> loadByIdentity(CaIdentity identity) {
        return Mono.defer(() -> Mono.justOrEmpty(findEntryByIdentity(identity)));
    }

    private List<CaEntry> findRootCAs() {
        List<CaEntry> roots = new ArrayList<>();
        for (CaEntry entry : store.values()) {
            if (entry.identity().type() == CaType.ROOT) {
                roots.add(entry);
            }
        }
        return List.copyOf(roots);
    }

    private List<CaEntry> findIntermediateCAs() {
        List<CaEntry> intermediates = new ArrayList<>();
        for (CaEntry entry : store.values()) {
            if (entry.identity().type() == CaType.INTERMEDIATE) {
                intermediates.add(entry);
            }
        }
        return List.copyOf(intermediates);
    }

    @Override
    public Mono<CaHierarchy> loadHierarchy() {
        return Mono.fromSupplier(() -> new CaHierarchy(findRootCAs(), findIntermediateCAs()));
    }

    /**
     * Clears all stored entries. Used for test reset between scenarios.
     */
    public void clear() {
        store.clear();
    }
}
