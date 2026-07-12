package com.magrathea.trustengine.application.x509.profile;

/** Loads the retained YAML bytes for an approved certificate profile path. */
@FunctionalInterface
public interface CertificateProfileContentLoaderPort {
    byte[] load(String profilePath);
}
