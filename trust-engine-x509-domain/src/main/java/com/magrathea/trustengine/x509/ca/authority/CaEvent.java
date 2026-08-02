package com.magrathea.trustengine.x509.ca.authority;

public sealed interface CaEvent permits CaCreated, CaStatusChanged, CaKeyGenerationBound, CaInitialCertificateAttached, CaActivated {
}
