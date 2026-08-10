package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

public interface SigningService {
    byte[] sign(SigningKeyReference keyReference, byte[] tbsCertDer, String algorithm);
}
