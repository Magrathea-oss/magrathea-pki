package com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfile;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException.Reason;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.OcspSigningProfile;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.OcspSigningProfile.CertificateIdDigest;
import com.magrathea.trustengine.application.x509.certificate.revocation.ocsp.OcspSigningProfiles;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import reactor.core.publisher.Mono;

/** Admits immutable signing and CertID digest selections for delegated OCSP responders. */
public final class SnakeYamlOcspSigningProfiles implements OcspSigningProfiles {
    private static final Set<String> FIELDS = Set.of("schemaVersion", "signatureSuite", "certificateIdDigest");
    private final Map<SigningKeyReference, OcspSigningProfile> profiles;

    public SnakeYamlOcspSigningProfiles(Map<SigningKeyReference, byte[]> yaml) {
        profiles = yaml.entrySet().stream().collect(Collectors.toUnmodifiableMap(
                Map.Entry::getKey, entry -> admit(entry.getValue().clone())));
    }

    @Override
    public Mono<OcspSigningProfile> findFor(SigningKeyReference responderKey) {
        return Mono.justOrEmpty(profiles.get(responderKey));
    }

    private static OcspSigningProfile admit(byte[] document) {
        var fields = X509SignatureProfileYaml.read(document, FIELDS);
        if (!fields.keySet().equals(FIELDS) || !"x509-ocsp-responder-v1".equals(fields.get("schemaVersion"))) {
            throw new IssuerSigningProfileException(Reason.INVALID_YAML);
        }
        var suite = IssuerSignatureSuite.fromWireToken(fields.get("signatureSuite"));
        var revision = X509SignatureProfileYaml.revision(document);
        try {
            var digest = CertificateIdDigest.valueOf(fields.get("certificateIdDigest"));
            return new OcspSigningProfile(new IssuerSigningProfile(revision, suite), digest);
        } catch (IllegalArgumentException failure) {
            throw new IssuerSigningProfileException(Reason.INVALID_YAML, failure);
        }
    }
}
