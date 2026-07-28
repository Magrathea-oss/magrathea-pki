package com.magrathea.trustengine.x509.distribution;

import java.util.Optional;

public interface CertificateRepository {
    Optional<byte[]> findBySerial(String serialNumber);
    Optional<java.util.List<byte[]>> findIssuerChain(String serialNumber);
}
