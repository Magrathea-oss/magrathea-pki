package com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfile;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileCatalog;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import reactor.core.publisher.Mono;

/** Immutable startup catalog that binds strictly admitted YAML profiles to opaque PKI key references. */
public final class SnakeYamlIssuerSigningProfileCatalog implements IssuerSigningProfileCatalog {
    private final Map<SigningKeyReference, IssuerSigningProfile> profiles;

    public SnakeYamlIssuerSigningProfileCatalog(Map<SigningKeyReference, byte[]> yamlProfiles) {
        profiles = yamlProfiles.entrySet().stream().collect(Collectors.toUnmodifiableMap(
                Map.Entry::getKey, entry -> admit(entry.getValue().clone())));
    }

    @Override
    public Mono<IssuerSigningProfile> findFor(SigningKeyReference keyReference) {
        return Mono.justOrEmpty(profiles.get(keyReference));
    }

    private static IssuerSigningProfile admit(byte[] document) {
        var fields = X509SignatureProfileYaml.read(document, Set.of("schemaVersion", "signatureSuite"));
        if (!"x509-issuer-signing-v1".equals(fields.get("schemaVersion"))) {
            throw new IssuerSigningProfileException(IssuerSigningProfileException.Reason.INVALID_YAML);
        }
        if (!fields.containsKey("signatureSuite")) {
            throw new IssuerSigningProfileException(IssuerSigningProfileException.Reason.MISSING_SUITE);
        }
        return new IssuerSigningProfile(X509SignatureProfileYaml.revision(document),
                IssuerSignatureSuite.fromWireToken(fields.get("signatureSuite")));
    }

}
