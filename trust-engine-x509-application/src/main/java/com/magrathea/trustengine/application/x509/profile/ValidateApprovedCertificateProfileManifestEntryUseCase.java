package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleState;
import java.util.Objects;

/**
 * Validates raw, already-parsed approved-manifest fields before loading profile content.
 *
 * <p>Traceability: UC-X509-PROFILE-INTEGRITY; feature
 * {@code features/x509/certificate-profile-integrity.feature}; ARC42 requirements appendix,
 * REQ-X509-PROFILE-INTEGRITY-014.
 */
public final class ValidateApprovedCertificateProfileManifestEntryUseCase {
    private final CertificateProfileContentLoaderPort contentLoader;
    private final VerifyApprovedCertificateProfileIntegrityUseCase verificationUseCase;
    private final CertificateProfileLifecycleStateTokenParserPort lifecycleStateTokenParser;

    public ValidateApprovedCertificateProfileManifestEntryUseCase(
            CertificateProfileContentLoaderPort contentLoader,
            VerifyApprovedCertificateProfileIntegrityUseCase verificationUseCase,
            CertificateProfileLifecycleStateTokenParserPort lifecycleStateTokenParser) {
        this.contentLoader = Objects.requireNonNull(contentLoader, "contentLoader must not be null");
        this.verificationUseCase = Objects.requireNonNull(
                verificationUseCase, "verificationUseCase must not be null");
        this.lifecycleStateTokenParser = Objects.requireNonNull(
                lifecycleStateTokenParser, "lifecycleStateTokenParser must not be null");
    }

    public ApprovedCertificateProfileManifestEntryValidationResult validate(
            String profilePath,
            String expectedProfileId,
            String lifecycleState) {
        Objects.requireNonNull(profilePath, "profilePath must not be null");
        Objects.requireNonNull(lifecycleState, "lifecycleState must not be null");

        CertificateProfileId validatedProfileId;
        try {
            validatedProfileId = new CertificateProfileId(expectedProfileId);
        } catch (IllegalArgumentException malformedExpectedProfileId) {
            return ApprovedCertificateProfileManifestEntryValidationResult.malformedExpectedProfileId();
        }

        CertificateProfileLifecycleState validatedLifecycleState = lifecycleStateTokenParser.parse(lifecycleState)
                .orElseThrow(() -> new IllegalArgumentException(
                        "Unsupported certificate profile lifecycle state: " + lifecycleState));
        ApprovedCertificateProfileManifestEntry manifestEntry =
                new ApprovedCertificateProfileManifestEntry(
                        profilePath, validatedProfileId, validatedLifecycleState);
        byte[] retainedYamlBytes = Objects.requireNonNull(
                contentLoader.load(profilePath), "contentLoader must return retained YAML bytes");
        return ApprovedCertificateProfileManifestEntryValidationResult.verified(
                verificationUseCase.verify(manifestEntry, retainedYamlBytes));
    }
}
