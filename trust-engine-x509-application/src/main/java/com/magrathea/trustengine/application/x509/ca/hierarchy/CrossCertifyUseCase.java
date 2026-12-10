package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuanceCommand;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSigningCoordinator;
import com.magrathea.trustengine.x509.certificate.issuance.ValidityComputer;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import reactor.core.publisher.Mono;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Application use case for cross-certification between two root CAs (mesh trust).
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-007.
 */
public final class CrossCertifyUseCase implements CrossCertifyPort {

    private final CertificateSigningCoordinator signingCoordinator;
    private final CaSubjectPublicKeyPort subjectPublicKeys;
    private final CaHierarchyEntryRepositoryPort entries;
    private final Clock clock;

    public CrossCertifyUseCase(
            CertificateSigningCoordinator signingCoordinator,
            CaSubjectPublicKeyPort subjectPublicKeys,
            CaHierarchyEntryRepositoryPort entries,
            Clock clock) {
        this.signingCoordinator = Objects.requireNonNull(
                signingCoordinator, "signingCoordinator must not be null");
        this.subjectPublicKeys = Objects.requireNonNull(
                subjectPublicKeys, "subjectPublicKeys must not be null");
        this.entries = Objects.requireNonNull(entries, "entries must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    @Override
    public Mono<CrossCertifyResult> crossCertify(CrossCertifyCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        return Mono.zip(load(command.firstIdentity()), load(command.secondIdentity()))
                .flatMap(found -> issue(command, found.getT1(), found.getT2()))
                .onErrorResume(IllegalArgumentException.class,
                        failure -> Mono.just(new CrossCertifyResult.Failure(failure.getMessage())));
    }

    private Mono<Optional<CaEntry>> load(CaIdentity identity) {
        return entries.loadByIdentity(identity).map(Optional::of).defaultIfEmpty(Optional.empty());
    }

    private Mono<CrossCertifyResult> issue(
            CrossCertifyCommand command,
            Optional<CaEntry> firstEntry,
            Optional<CaEntry> secondEntry) {
        if (firstEntry.isEmpty() || secondEntry.isEmpty()) {
            return Mono.just(new CrossCertifyResult.Failure("BOTH_CAS_MUST_EXIST"));
        }
        return Mono.zip(
                        resolveSubjectPublicKey(command.firstSigningKeyReference(), "FIRST_CA_PUBLIC_KEY_NOT_FOUND"),
                        resolveSubjectPublicKey(command.secondSigningKeyReference(), "SECOND_CA_PUBLIC_KEY_NOT_FOUND"))
                .flatMap(keys -> issue(command, keys.getT1(), keys.getT2()));
    }

    private Mono<byte[]> resolveSubjectPublicKey(
            SigningKeyReference keyReference,
            String failureReason) {
        return subjectPublicKeys.subjectPublicKeyInfo(keyReference)
                .switchIfEmpty(Mono.error(() -> new IllegalArgumentException(failureReason)));
    }

    private Mono<CrossCertifyResult> issue(
            CrossCertifyCommand command, byte[] firstCaPublicKey, byte[] secondCaPublicKey) {
        Instant now = clock.instant();
        Instant notAfter = ValidityComputer.computeNotAfter(now, command.profile().validityDays().value());
        CertificateIssuanceCommand firstToSecondRequest = new CertificateIssuanceCommand(
                command.profileId(), command.firstSigningKeyReference(), command.secondIdentity().subject(),
                now, notAfter, secondCaPublicKey, false);
        CertificateIssuanceCommand secondToFirstRequest = new CertificateIssuanceCommand(
                command.profileId(), command.secondSigningKeyReference(), command.firstIdentity().subject(),
                now, notAfter, firstCaPublicKey, false);
        return signingCoordinator.issueEndEntity(
                        firstToSecondRequest, command.profile(), command.profile().basicConstraints(),
                        command.firstIdentity().subject())
                .flatMap(firstToSecond -> signingCoordinator.issueEndEntity(
                                secondToFirstRequest, command.profile(), command.profile().basicConstraints(),
                                command.secondIdentity().subject())
                        .map(secondToFirst -> new CrossCertifyResult.Success(firstToSecond.certificate(), secondToFirst.certificate())));
    }

}
