package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase.Selection;
import com.magrathea.trustengine.x509.certificate.revocation.Crl;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.util.Objects;

/** Application document pairing semantic CRL facts with its encoded DER artifact. */
public final class CrlDocument {

    private final Crl crl;
    private final byte[] derBytes;
    private final Selection signingSelection;
    private final SigningKeyReference issuerSigningKey;

    public CrlDocument(Crl crl, byte[] derBytes, Selection signingSelection, SigningKeyReference issuerSigningKey) {
        this.crl = Objects.requireNonNull(crl, "crl must not be null");
        this.signingSelection = Objects.requireNonNull(signingSelection, "signingSelection");
        this.issuerSigningKey = Objects.requireNonNull(issuerSigningKey, "issuerSigningKey");
        this.derBytes = Objects.requireNonNull(derBytes, "derBytes must not be null").clone();
    }

    public Crl crl() {
        return crl;
    }

    public Selection signingSelection() {
        return signingSelection;
    }

    public SigningKeyReference issuerSigningKey() {
        return issuerSigningKey;
    }

    public byte[] derBytes() {
        return derBytes.clone();
    }
}
