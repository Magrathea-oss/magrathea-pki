package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileIntegrityOutcome;
import com.magrathea.trustengine.x509.profile.CertificateProfileIntegrityResult;
import java.time.Clock;
import java.util.Objects;
import java.util.Optional;

/**
 * Verifies an already loaded approved manifest entry against retained CertificateProfile YAML bytes.
 *
 * <p>Traceability: UC-X509-PROFILE-INTEGRITY; feature
 * {@code features/x509/certificate-profile-integrity.feature}; ARC42 requirements appendix,
 * REQ-X509-PROFILE-INTEGRITY-001 and REQ-X509-PROFILE-INTEGRITY-002.
 */
public final class VerifyApprovedCertificateProfileIntegrityUseCase {
    private final CertificateProfileYamlAdmissionPort admissionPort;
    private final CertificateProfileIntegrityFailureAuditPort failureAuditPort;
    private final Clock clock;
    private final CertificateProfileIntegrityActorProviderPort actorProvider;

    public VerifyApprovedCertificateProfileIntegrityUseCase(
            CertificateProfileYamlAdmissionPort admissionPort,
            CertificateProfileIntegrityFailureAuditPort failureAuditPort,
            Clock clock,
            CertificateProfileIntegrityActorProviderPort actorProvider) {
        this.admissionPort = Objects.requireNonNull(admissionPort, "admissionPort must not be null");
        this.failureAuditPort = Objects.requireNonNull(failureAuditPort, "failureAuditPort must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.actorProvider = Objects.requireNonNull(actorProvider, "actorProvider must not be null");
    }

    public CertificateProfileIntegrityVerification verify(
            ApprovedCertificateProfileManifestEntry manifestEntry,
            byte[] retainedYamlBytes) {
        Objects.requireNonNull(manifestEntry, "manifestEntry must not be null");
        Objects.requireNonNull(retainedYamlBytes, "retainedYamlBytes must not be null");

        CertificateProfileAdmissionResult admissionResult = admissionPort.admit(retainedYamlBytes.clone());
        if (admissionResult.identity().isEmpty()) {
            return new CertificateProfileIntegrityVerification(
                    manifestEntry, admissionResult, Optional.empty());
        }

        CertificateProfileIntegrityResult integrityResult = CertificateProfileIntegrityResult.compare(
                manifestEntry.expectedProfileId(),
                admissionResult.identity().orElseThrow().certificateProfileId());
        if (integrityResult.outcome() == CertificateProfileIntegrityOutcome.PROFILE_ID_MISMATCH) {
            failureAuditPort.record(new CertificateProfileIntegrityFailureAuditEvent(
                    manifestEntry.profilePath(),
                    integrityResult.expectedProfileId(),
                    integrityResult.computedProfileId(),
                    actorProvider.actorOrSystemIdentity(),
                    clock.instant(),
                    CertificateProfileIntegrityFailureReason.PROFILE_ID_MISMATCH,
                    integrityResult.outcome()));
        }
        return new CertificateProfileIntegrityVerification(
                manifestEntry, admissionResult, Optional.of(integrityResult));
    }
}
