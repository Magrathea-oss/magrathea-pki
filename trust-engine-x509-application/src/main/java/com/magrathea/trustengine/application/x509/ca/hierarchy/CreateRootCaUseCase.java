package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuanceCommand;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSigningCoordinator;
import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.ValidityComputer;
import java.time.Clock;
import java.util.List;
import java.util.Objects;
import reactor.core.publisher.Mono;

/**
 * Creates a self-signed root CA using the public key resolved for its PKI key reference.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-001.
 */
public final class CreateRootCaUseCase implements CreateRootCaPort {
    private final CertificateSigningCoordinator signingCoordinator;
    private final CaSubjectPublicKeyPort subjectPublicKeys;
    private final CaHierarchyEntryRepositoryPort entries;
    private final Clock clock;

    public CreateRootCaUseCase(CertificateSigningCoordinator signingCoordinator,
            CaSubjectPublicKeyPort subjectPublicKeys, CaHierarchyEntryRepositoryPort entries, Clock clock) {
        this.signingCoordinator = Objects.requireNonNull(signingCoordinator, "signingCoordinator");
        this.subjectPublicKeys = Objects.requireNonNull(subjectPublicKeys, "subjectPublicKeys");
        this.entries = Objects.requireNonNull(entries, "entries");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public Mono<CreateRootCaResult> createRootCa(CreateRootCaCommand command) {
        Objects.requireNonNull(command, "command");
        return Mono.defer(() -> {
            if (command.identity().type() != CaType.ROOT) {
                return Mono.just(new CreateRootCaResult.Failure("Root CA identity must have type ROOT"));
            }
            var notBefore = clock.instant();
            var notAfter = ValidityComputer.computeNotAfter(
                    notBefore, command.profile().validityDays().value());
            return subjectPublicKeys.subjectPublicKeyInfo(command.signingKeyReference())
                    .switchIfEmpty(Mono.error(() -> new IllegalArgumentException(
                            "CA signing key has no subject public key")))
                    .flatMap(subjectPublicKeyInfo -> {
                        CertificateIssuanceCommand request = new CertificateIssuanceCommand(
                                command.profileId(),
                                command.signingKeyReference(),
                                command.identity().subject(),
                                notBefore,
                                notAfter,
                                subjectPublicKeyInfo,
                                true);
                        return signingCoordinator.issueSelfIssuedRoot(request, command.profile())
                                .flatMap(signed -> persist(command, signed.certificate()));
                    });
        }).onErrorResume(IllegalArgumentException.class,
                error -> Mono.just(new CreateRootCaResult.Failure(error.getMessage())));
    }

    private Mono<CreateRootCaResult> persist(
            CreateRootCaCommand command,
            IssuedCertificate certificate) {
        CaEntry entry = new CaEntry(command.identity(), certificate, List.of());
        return entries.save(entry)
                .then(entries.loadByIdentity(command.identity())
                        .<CreateRootCaResult>map(CreateRootCaResult.Success::new)
                        .switchIfEmpty(Mono.just(new CreateRootCaResult.Failure("ROOT_CA_NOT_STORED"))));
    }
}
