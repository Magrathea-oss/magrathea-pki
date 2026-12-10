package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuanceCommand;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSigningCoordinator;
import com.magrathea.trustengine.application.x509.certificate.issuance.SignedCertificate;
import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import reactor.core.publisher.Mono;

import java.util.Objects;

/**
 * Application use case for orchestrating renewal of a CA certificate.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-008.
 */
public final class RenewCaCertificateUseCase implements RenewCaCertificatePort {

    private final CertificateSigningCoordinator signingCoordinator;
    private final CaSubjectPublicKeyPort subjectPublicKeys;
    private final CaHierarchyEntryRepositoryPort entries;

    public RenewCaCertificateUseCase(
            CertificateSigningCoordinator signingCoordinator,
            CaSubjectPublicKeyPort subjectPublicKeys,
            CaHierarchyEntryRepositoryPort entries) {
        this.signingCoordinator = Objects.requireNonNull(
                signingCoordinator, "signingCoordinator must not be null");
        this.subjectPublicKeys = Objects.requireNonNull(
                subjectPublicKeys, "subjectPublicKeys must not be null");
        this.entries = Objects.requireNonNull(entries, "entries must not be null");
    }

    @Override
    public Mono<RenewCaCertificateResult> renewCaCertificate(RenewCaCertificateCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        return entries.loadByIdentity(command.identity())
                .flatMap(entry -> renew(command, entry))
                .defaultIfEmpty(new RenewCaCertificateResult.Failure("CA_NOT_FOUND"))
                .onErrorResume(IllegalArgumentException.class,
                        failure -> Mono.just(new RenewCaCertificateResult.Failure(failure.getMessage())));
    }

    private Mono<RenewCaCertificateResult> renew(RenewCaCertificateCommand command, CaEntry entry) {
        IssuedCertificate currentCert = entry.certificate();
        boolean selfIssued = currentCert.issuer().equals(currentCert.subject());
        return subjectPublicKeys.subjectPublicKeyInfo(command.subjectPublicKeyReference())
                .switchIfEmpty(Mono.error(() -> new IllegalArgumentException("CA_SUBJECT_PUBLIC_KEY_NOT_FOUND")))
                .flatMap(publicKey -> issue(command, currentCert, publicKey, selfIssued));
    }

    private Mono<RenewCaCertificateResult> issue(
            RenewCaCertificateCommand command, IssuedCertificate currentCert, byte[] publicKey, boolean selfIssued) {
        CertificateIssuanceCommand request = new CertificateIssuanceCommand(
                command.profileId(), command.signingKeyReference(), command.identity().subject(),
                command.newNotBefore(), command.newNotAfter(), publicKey, selfIssued);
        Mono<SignedCertificate> renewedCertificate = selfIssued
                ? signingCoordinator.issueSelfIssuedRoot(request, command.profile())
                : signingCoordinator.issueEndEntity(
                        request, command.profile(), command.profile().basicConstraints(), currentCert.issuer());
        return renewedCertificate.map(signed -> new RenewCaCertificateResult.Success(signed.certificate()));
    }
}
