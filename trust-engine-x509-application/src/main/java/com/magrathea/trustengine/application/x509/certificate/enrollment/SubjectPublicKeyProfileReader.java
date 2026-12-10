package com.magrathea.trustengine.application.x509.certificate.enrollment;

import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import java.util.Optional;

/** Identifies the supported key profile from a DER SubjectPublicKeyInfo document. */
@FunctionalInterface
public interface SubjectPublicKeyProfileReader {
    Optional<SubjectPublicKeyProfile> identify(byte[] subjectPublicKeyInfo);
}
