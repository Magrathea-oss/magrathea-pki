package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.kms.key.KeyHandle;

public interface SigningService {
    byte[] sign(KeyHandle keyHandle, byte[] tbsCertDer, String algorithm);
}
