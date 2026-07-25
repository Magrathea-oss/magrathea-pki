package com.magrathea.trustengine.x509.profile;

import java.util.List;
import java.util.Optional;

public interface CertificateProfileRepository {
    Optional<CertificateProfile> findById(CertificateProfileId profileId);
    List<CertificateProfile> findAll();
}
