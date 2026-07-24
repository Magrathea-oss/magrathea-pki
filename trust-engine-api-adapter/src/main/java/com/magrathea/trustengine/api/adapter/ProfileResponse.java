package com.magrathea.trustengine.api.adapter;

import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.util.List;
import org.springframework.hateoas.Link;

/**
 * Reactive REST response DTO for an X.509 certificate profile resource with HATEOAS links.
 *
 * <p>Traceability: UC-X509-PROFILE-ADMIT, UC-X509-PROFILE-LIST, UC-X509-PROFILE-GET.
 */
public record ProfileResponse(
        String profileId,
        String subjectTemplate,
        List<String> publicKeyAlgorithms,
        int validityDays,
        List<String> keyUsages,
        List<String> extendedKeyUsages,
        boolean ca,
        List<Link> links) {

    public static ProfileResponse fromProfile(CertificateProfileId profileId, CertificateProfile profile, List<Link> links) {
        return new ProfileResponse(
                profileId.value(),
                profile.subjectTemplate().value(),
                profile.publicKeyAlgorithms().stream()
                        .map(com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile::wireToken)
                        .toList(),
                profile.validityDays().value(),
                profile.keyUsages().stream()
                        .map(com.magrathea.trustengine.x509.profile.KeyUsage::wireToken)
                        .toList(),
                profile.extendedKeyUsages().stream()
                        .map(com.magrathea.trustengine.x509.profile.ExtendedKeyUsage::wireToken)
                        .toList(),
                profile.basicConstraints().ca(),
                List.copyOf(links));
    }
}
