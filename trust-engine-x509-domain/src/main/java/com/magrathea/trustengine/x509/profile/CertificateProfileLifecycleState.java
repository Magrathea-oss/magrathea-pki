package com.magrathea.trustengine.x509.profile;

/** Semantic status used by the legacy approved-profile manifest projection. */
public enum CertificateProfileLifecycleState {
    draft,
    active,
    deprecated,
    revoked,
    archived
}
