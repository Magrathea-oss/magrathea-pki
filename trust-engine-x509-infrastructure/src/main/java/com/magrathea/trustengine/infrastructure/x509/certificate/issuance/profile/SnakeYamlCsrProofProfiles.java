package com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile;

import com.magrathea.trustengine.application.x509.certificate.csr.CsrProofProfile;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrProofProfiles;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException.Reason;
import java.util.Optional;
import java.util.Set;

/** Admits the exact PKCS#10 proof profile selected by a deployment. */
public final class SnakeYamlCsrProofProfiles implements CsrProofProfiles {
    private static final Set<String> FIELDS = Set.of("schemaVersion", "signatureSuite");
    private final Optional<CsrProofProfile> profile;

    public SnakeYamlCsrProofProfiles(Optional<byte[]> yaml) {
        profile = yaml.map(byte[]::clone).map(SnakeYamlCsrProofProfiles::admit);
    }

    @Override
    public Optional<CsrProofProfile> selected() {
        return profile;
    }

    private static CsrProofProfile admit(byte[] document) {
        var fields = X509SignatureProfileYaml.read(document, FIELDS);
        if (!fields.keySet().equals(FIELDS) || !"x509-csr-proof-v1".equals(fields.get("schemaVersion"))) {
            throw new IssuerSigningProfileException(Reason.INVALID_YAML);
        }
        var suite = CsrProofProfile.Suite.fromWireToken(fields.get("signatureSuite"))
                .orElseThrow(() -> new IssuerSigningProfileException(Reason.UNKNOWN_SUITE));
        return new CsrProofProfile(X509SignatureProfileYaml.revision(document), suite);
    }
}
