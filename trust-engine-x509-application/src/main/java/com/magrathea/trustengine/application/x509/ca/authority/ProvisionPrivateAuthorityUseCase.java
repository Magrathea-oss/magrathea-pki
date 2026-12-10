package com.magrathea.trustengine.application.x509.ca.authority;

import com.magrathea.trustengine.application.x509.ca.authority.PrivateAuthorityException.Reason;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CaSubjectPublicKeyPort;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateDerEncoder;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuanceCommand;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSigningCoordinator;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileRepositoryPort;
import com.magrathea.trustengine.x509.ca.authority.CaStatus;
import com.magrathea.trustengine.x509.ca.authority.CertificationAuthority;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.issuance.ValidityComputer;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.Optional;
import reactor.core.publisher.Mono;

/** Provisions the first certificate and registers a staging CA only after signing has succeeded. */
public final class ProvisionPrivateAuthorityUseCase {
    private final PrivateAuthorityRepository authorities;
    private final CertificateProfileRepositoryPort profiles;
    private final CaSubjectPublicKeyPort publicKeys;
    private final CertificateSigningCoordinator signing;
    private final CertificateDerEncoder encoding;
    private final Clock clock;

    public ProvisionPrivateAuthorityUseCase(PrivateAuthorityRepository authorities, CertificateProfileRepositoryPort profiles,
            CaSubjectPublicKeyPort publicKeys, CertificateSigningCoordinator signing, CertificateDerEncoder encoding,
            Clock clock) {
        this.authorities = authorities;
        this.profiles = profiles;
        this.publicKeys = publicKeys;
        this.signing = signing;
        this.encoding = encoding;
        this.clock = clock;
    }

    public Mono<RegisteredAuthority> provision(Command command) {
        return authorities.find(command.id()).map(Optional::of).defaultIfEmpty(Optional.empty())
                .flatMap(existing -> existing.isPresent()
                        ? Mono.fromSupplier(() -> requireSame(command, existing.orElseThrow()))
                        : profiles.findById(command.profile())
                                .switchIfEmpty(Mono.error(new PrivateAuthorityException(Reason.INVALID_PROFILE)))
                                .flatMap(profile -> provisionNew(command, profile)));
    }

    private Mono<RegisteredAuthority> provisionNew(Command command, CertificateProfile profile) {
        if (!profile.basicConstraints().ca() || !profile.keyUsages().contains(KeyUsage.keyCertSign)
                || !profile.keyUsages().contains(KeyUsage.cRLSign)) {
            return Mono.error(new PrivateAuthorityException(Reason.INVALID_PROFILE));
        }
        var parent = command.parent().isEmpty() ? Mono.just(Optional.<RegisteredAuthority>empty())
                : authorities.find(command.parent().orElseThrow())
                        .switchIfEmpty(Mono.error(new PrivateAuthorityException(Reason.INVALID_PARENT)))
                        .map(Optional::of);
        return parent.flatMap(issuer -> publicKeys.subjectPublicKeyInfo(command.signingKey())
                .switchIfEmpty(Mono.error(new PrivateAuthorityException(Reason.SIGNING_KEY_UNAVAILABLE)))
                .flatMap(publicKey -> sign(command, profile, issuer, publicKey)));
    }

    private Mono<RegisteredAuthority> sign(Command command, CertificateProfile profile,
            Optional<RegisteredAuthority> parent, byte[] publicKey) {
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        Instant expires = ValidityComputer.computeNotAfter(now, profile.validityDays().value());
        int pathLength = profile.basicConstraints().pathLength();
        var issuer = parent.orElse(null);
        CaId issuerId = command.id();
        SigningKeyReference issuerKey = command.signingKey();
        byte[] issuerPublicKey = publicKey;
        String issuerSubject = command.subject();
        if (issuer != null) {
            requireActiveParent(issuer, now, pathLength);
            issuerId = issuer.authority().id();
            issuerKey = issuer.signingKey();
            issuerPublicKey = issuer.publicKeyInfo();
            issuerSubject = issuer.subject();
            if (expires.isAfter(issuer.notAfter())) expires = issuer.notAfter();
        }
        var cert = new CertificateIssuanceCommand(command.profile(), issuerKey, command.subject(),
                now, expires, publicKey, issuer == null);
        var authority = issuer == null ? CertificationAuthority.createRoot(command.id(), pathLength, now)
                : CertificationAuthority.createIntermediate(command.id(), issuerId, pathLength, now);
        var exactIssuer = issuerId;
        return signing.issueBound(cert, profile, issuerSubject, issuerPublicKey)
                .flatMap(signed -> authorities.register(new RegisteredAuthority(authority.withStatus(CaStatus.ACTIVE),
                        command.subject(), command.signingKey(),
                        CertificateId.of(exactIssuer, signed.certificate().tbsStruct().serial()), command.profile(),
                        signed.issuerSigningSelection(), cert.notBefore(), cert.notAfter(),
                        publicKey, encoding.encode(signed))));
    }

    private static void requireActiveParent(RegisteredAuthority parent, Instant now, int childPathLength) {
        if (!parent.activeAt(now) || childPathLength >= parent.authority().pathLength()) {
            throw new PrivateAuthorityException(Reason.INVALID_PARENT);
        }
    }

    private static RegisteredAuthority requireSame(Command command, RegisteredAuthority existing) {
        if (!Objects.equals(command.parent().orElse(null), existing.authority().parentCaId())
                || !command.subject().equals(existing.subject()) || !command.signingKey().equals(existing.signingKey())
                || !command.profile().equals(existing.certificateProfile())) {
            throw new PrivateAuthorityException(Reason.CONFLICT);
        }
        return existing;
    }

    public record Command(CaId id, Optional<CaId> parent, String subject, CertificateProfileId profile,
            SigningKeyReference signingKey) {}
}
