package com.magrathea.trustengine.application.x509.certificate.enrollment;

import com.magrathea.trustengine.application.x509.ca.authority.PrivateAuthorityRepository;
import com.magrathea.trustengine.application.x509.ca.authority.RegisteredAuthority;
import com.magrathea.trustengine.application.x509.certificate.csr.CertificateSigningRequest;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrParsingPort;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrParsingResult;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrValidationPort;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrValidationResult;
import com.magrathea.trustengine.application.x509.certificate.csr.ParseCsrCommand;
import com.magrathea.trustengine.application.x509.certificate.csr.ValidateCsrCommand;
import com.magrathea.trustengine.application.x509.certificate.enrollment.PrivateCertificateException.Reason;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateDerEncoder;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuanceCommand;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSigningCoordinator;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileRepositoryPort;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.issuance.ValidityComputer;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import java.time.Clock;
import java.util.Optional;
import java.time.temporal.ChronoUnit;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;

/** Verifies proof of possession and commits an issuer-bound leaf before returning its receipt. */
public final class EnrollPrivateCertificateUseCase {
    private final PrivateAuthorityRepository authorities;
    private final PrivateCertificateRepository certificates;
    private final CertificateProfileRepositoryPort profiles;
    private final CsrParsingPort parser;
    private final CsrValidationPort validator;
    private final SubjectPublicKeyProfileReader keyProfiles;
    private final CertificateSigningCoordinator signing;
    private final CertificateDerEncoder encoding;
    private final Clock clock;
    private final Scheduler proofWorker;

    public EnrollPrivateCertificateUseCase(PrivateAuthorityRepository authorities,
            PrivateCertificateRepository certificates, CertificateProfileRepositoryPort profiles,
            CsrParsingPort parser, CsrValidationPort validator, SubjectPublicKeyProfileReader keyProfiles,
            CertificateSigningCoordinator signing, CertificateDerEncoder encoding, Clock clock, Scheduler proofWorker) {
        this.authorities = authorities;
        this.certificates = certificates;
        this.profiles = profiles;
        this.parser = parser;
        this.validator = validator;
        this.keyProfiles = keyProfiles;
        this.signing = signing;
        this.encoding = encoding;
        this.clock = clock;
        this.proofWorker = proofWorker;
    }

    public Mono<RegisteredCertificate> enroll(CaId issuer, CertificateProfileId profileId, byte[] request) {
        return enroll(issuer, profileId, request, Optional.empty());
    }

    public Mono<RegisteredCertificate> enroll(CaId issuer, CertificateProfileId profileId, byte[] request,
            String authenticatedActor) {
        return enroll(issuer, profileId, request, Optional.of(authenticatedActor));
    }

    private Mono<RegisteredCertificate> enroll(CaId issuer, CertificateProfileId profileId, byte[] request,
            Optional<String> actor) {
        byte[] csr = request.clone();
        return profiles.findById(profileId)
                .filter(EnrollPrivateCertificateUseCase::leafProfile)
                .switchIfEmpty(Mono.error(() -> new PrivateCertificateException(Reason.PROFILE_UNAVAILABLE)))
                .flatMap(profile -> Mono.fromCallable(() -> verify(csr, profile)).subscribeOn(proofWorker)
                        .flatMap(proof -> authorities.find(issuer)
                                .switchIfEmpty(Mono.error(() -> new PrivateCertificateException(Reason.ISSUER_UNAVAILABLE)))
                                .flatMap(authority -> issue(authority, profileId, profile, proof, actor))));
    }

    private static boolean leafProfile(CertificateProfile profile) {
        return !profile.basicConstraints().ca() && !profile.keyUsages().contains(KeyUsage.keyCertSign)
                && !profile.keyUsages().contains(KeyUsage.cRLSign);
    }

    private VerifiedCsr verify(byte[] bytes, CertificateProfile profile) {
        if (parser.parse(new ParseCsrCommand(bytes)) instanceof CsrParsingResult.Success parsed) {
            var csr = parsed.certificateSigningRequest();
            boolean admittedKey = keyProfiles.identify(csr.publicKey().derEncodedBytes())
                    .filter(profile.publicKeyAlgorithms()::contains).isPresent();
            if (admittedKey && csr.extensions().isEmpty()
                    && validator.validate(new ValidateCsrCommand(bytes, null)) instanceof CsrValidationResult.Success proof) {
                return new VerifiedCsr(csr, proof.profileRevision());
            }
        }
        throw new PrivateCertificateException(Reason.CSR_REJECTED);
    }

    private Mono<RegisteredCertificate> issue(RegisteredAuthority issuer, CertificateProfileId id,
            CertificateProfile profile, VerifiedCsr proof, Optional<String> actor) {
        var now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        if (issuer.authority().parentCaId() == null || !issuer.activeAt(now)) {
            return Mono.error(new PrivateCertificateException(Reason.ISSUER_UNAVAILABLE));
        }
        var expires = ValidityComputer.computeNotAfter(now, profile.validityDays().value());
        var request = new CertificateIssuanceCommand(id, issuer.signingKey(), proof.csr().subject(), now,
                expires.isBefore(issuer.notAfter()) ? expires : issuer.notAfter(),
                proof.csr().publicKey().derEncodedBytes(), false);
        return signing.issueBound(request, profile, issuer.subject(), issuer.publicKeyInfo())
                .flatMap(signed -> certificates.register(new RegisteredCertificate(
                        CertificateId.of(issuer.authority().id(), signed.certificate().tbsStruct().serial()),
                        id, proof.revision(), signed.issuerSigningSelection(), encoding.encode(signed)),
                        actor.map(name -> new CertificateOperationAudit(name, clock.instant()))));
    }

    private record VerifiedCsr(CertificateSigningRequest csr, String revision) {}
}
