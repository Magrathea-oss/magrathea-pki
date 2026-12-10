package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfile;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase.Selection;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import java.util.Objects;

/** The issuance result paired with the exact bytes signed and the profile used for the operation. */
public record SignedCertificate(IssuedCertificate certificate, byte[] signedTbsDer,
        Selection issuerSigningSelection) {
    public SignedCertificate {
        Objects.requireNonNull(certificate, "certificate");
        Objects.requireNonNull(issuerSigningSelection, "issuerSigningSelection");
        signedTbsDer = signedTbsDer.clone();
    }

    public IssuerSigningProfile issuerSigningProfile() {
        return issuerSigningSelection.profile();
    }

    @Override
    public byte[] signedTbsDer() {
        return signedTbsDer.clone();
    }
}
