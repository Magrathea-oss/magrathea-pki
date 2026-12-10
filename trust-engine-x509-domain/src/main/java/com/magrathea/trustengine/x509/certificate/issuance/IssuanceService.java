package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Pure admission and profile-extension decisions for certificate issuance. */
public final class IssuanceService {
    public static void requireSelfIssuedRoot(boolean selfIssued) {
        if (!selfIssued) {
            throw new IllegalArgumentException("selfIssueRoot requires a self-issued request");
        }
    }

    public static void requireCaIssuer(BasicConstraints caConstraints) {
        if (!caConstraints.ca()) {
            throw new IllegalArgumentException("Issuing CA must have CA:TRUE basic constraint");
        }
    }

    public static Optional<IssuanceError.PathLengthViolation> pathLengthViolation(
            int requestedPathLength, BasicConstraints caConstraints) {
        if (requestedPathLength > caConstraints.pathLength()) {
            return Optional.of(new IssuanceError.PathLengthViolation(
                    requestedPathLength, caConstraints.pathLength()));
        }
        return Optional.empty();
    }

    public static List<ExtensionValue> extensionValuesFromProfile(CertificateProfile profile) {
        List<ExtensionValue> extensions = new ArrayList<>();
        extensions.add(new ExtensionValue.BasicConstraintsValue(
                profile.basicConstraints().ca(), profile.basicConstraints().pathLength()));
        if (!profile.keyUsages().isEmpty()) {
            extensions.add(new ExtensionValue.KeyUsageValue(profile.keyUsages()));
        }
        if (!profile.extendedKeyUsages().isEmpty()) {
            extensions.add(new ExtensionValue.ExtendedKeyUsageValue(profile.extendedKeyUsages()));
        }
        return List.copyOf(extensions);
    }

    private IssuanceService() {}
}
