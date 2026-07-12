package com.magrathea.trustengine.x509.profile;

public record CertificateProfileIntegrityResult(
        CertificateProfileId expectedProfileId,
        CertificateProfileId computedProfileId) {

    public CertificateProfileIntegrityResult {
        if (expectedProfileId == null || computedProfileId == null) {
            throw new IllegalArgumentException("Certificate profile integrity IDs must not be null");
        }
    }

    public static CertificateProfileIntegrityResult compare(
            CertificateProfileId expectedProfileId,
            CertificateProfileId computedProfileId) {
        return new CertificateProfileIntegrityResult(expectedProfileId, computedProfileId);
    }

    public boolean matches() {
        return expectedProfileId.equals(computedProfileId);
    }

    public CertificateProfileIntegrityOutcome outcome() {
        return matches()
                ? CertificateProfileIntegrityOutcome.MATCH
                : CertificateProfileIntegrityOutcome.PROFILE_ID_MISMATCH;
    }
}
