package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuanceCommand;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSigningCoordinator;
import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyError;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyService;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIssuerCertificateFacts;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.ValidityComputer;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import reactor.core.publisher.Mono;

/**
 * Creates and persists intermediate CAs through application-owned boundaries.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-002, REQ-X509-CA-HIERARCHY-005, REQ-X509-CA-HIERARCHY-006.
 */
public final class CreateIntermediateCaUseCase implements CreateIntermediateCaPort {
    private final CertificateSigningCoordinator signingCoordinator;
    private final CaSubjectPublicKeyPort subjectPublicKeys;
    private final CaHierarchyEntryRepositoryPort entries;
    private final Clock clock;

    public CreateIntermediateCaUseCase(
            CertificateSigningCoordinator signingCoordinator,
            CaSubjectPublicKeyPort subjectPublicKeys,
            CaHierarchyEntryRepositoryPort entries,
            Clock clock) {
        this.signingCoordinator = Objects.requireNonNull(signingCoordinator, "signingCoordinator");
        this.subjectPublicKeys = Objects.requireNonNull(subjectPublicKeys, "subjectPublicKeys");
        this.entries = Objects.requireNonNull(entries, "entries");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public Mono<CreateIntermediateCaResult> createIntermediateCa(CreateIntermediateCaCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        return Mono.defer(() -> entries.loadByIdentity(command.parentIdentity())
                .map(Optional::of)
                .defaultIfEmpty(Optional.empty())
                .flatMap(parent -> createAndPersist(command, parent)));
    }

    private Mono<CreateIntermediateCaResult> createAndPersist(
            CreateIntermediateCaCommand command,
            Optional<CaEntry> parentEntry) {
        Instant now = clock.instant();
        Optional<CaIssuerCertificateFacts> parentFacts = parentEntry.map(entry ->
                new CaIssuerCertificateFacts(entry.certificate().basicConstraints(),
                        entry.certificate().notBefore(), entry.certificate().notAfter()));
        Optional<CaHierarchyError> rejection = CaHierarchyService.intermediateCaRejection(
                command.identity(), command.profile(), command.parentIdentity(), now, parentFacts);
        if (rejection.isPresent()) {
            return Mono.just(new CreateIntermediateCaResult.Failure(rejection.orElseThrow()));
        }
        CaEntry parent = parentEntry.orElseThrow();
        SigningKeyReference issuerKey = parent.certificate().caKeyReference();
        Instant notAfter = ValidityComputer.computeNotAfter(now, command.profile().validityDays().value());
        return subjectPublicKeys.subjectPublicKeyInfo(command.subjectKeyReference())
                .map(Optional::of)
                .defaultIfEmpty(Optional.empty())
                .flatMap(subjectKey -> issueAndPersist(command, issuerKey, now, notAfter, subjectKey));
    }

    private Mono<CreateIntermediateCaResult> issueAndPersist(
            CreateIntermediateCaCommand command,
            SigningKeyReference issuerKey,
            Instant notBefore,
            Instant notAfter,
            Optional<byte[]> subjectKey) {
        if (subjectKey.isEmpty()) {
            return Mono.just(new CreateIntermediateCaResult.Failure(
                    new CaHierarchyError.CaKeyNotFound(command.subjectKeyReference())));
        }
        CertificateIssuanceCommand request = new CertificateIssuanceCommand(
                command.profileId(), issuerKey, command.identity().subject(), notBefore,
                notAfter, subjectKey.orElseThrow(), false);
        return signingCoordinator.issue(request, command.profile(), command.parentIdentity().subject())
                .flatMap(signed -> persist(command, signed.certificate()));
    }

    private Mono<CreateIntermediateCaResult> persist(
            CreateIntermediateCaCommand command,
            IssuedCertificate certificate) {
        CaEntry entry = new CaEntry(command.identity(), certificate, List.of());
        return entries.save(entry).then(entries.loadByIdentity(command.identity())
                .<CreateIntermediateCaResult>map(CreateIntermediateCaResult.Success::new)
                .switchIfEmpty(Mono.just(new CreateIntermediateCaResult.Failure(
                        new CaHierarchyError.ParentIsNotCa(command.parentIdentity())))));
    }
}
