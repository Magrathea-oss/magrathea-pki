package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;

import java.time.Instant;

public sealed interface IssuanceError {
    record UnknownProfile(CertificateProfileId profileId) implements IssuanceError {}
    record CaKeyNotFound(SigningKeyReference caKeyReference) implements IssuanceError {}
    record ExpiredCaCertificate(Instant notBefore, Instant notAfter) implements IssuanceError {}
    record PathLengthViolation(int requested, int max) implements IssuanceError {}
}
