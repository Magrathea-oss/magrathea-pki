package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException.Reason;

/** Sealed application errors for CRL generation. */
public sealed interface CrlError {

    /** The issuer signing key was not found or is not usable. */
    record CaKeyNotFound() implements CrlError {}

    record ProfileRejected(Reason reason) implements CrlError {}
}
