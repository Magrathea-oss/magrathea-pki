package com.magrathea.trustengine.infrastructure.x509.profile;

import com.magrathea.trustengine.application.x509.profile.CertificateProfileLifecycleStateTokenParserPort;
import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleState;
import java.util.Map;
import java.util.Optional;

/** Infrastructure adapter for the exact legacy manifest lifecycle-state vocabulary. */
public final class StrictCertificateProfileLifecycleStateTokenParserAdapter
        implements CertificateProfileLifecycleStateTokenParserPort {
    private static final Map<String, CertificateProfileLifecycleState> STATES = Map.of(
            "draft", CertificateProfileLifecycleState.draft,
            "active", CertificateProfileLifecycleState.active,
            "deprecated", CertificateProfileLifecycleState.deprecated,
            "revoked", CertificateProfileLifecycleState.revoked,
            "archived", CertificateProfileLifecycleState.archived);

    @Override
    public Optional<CertificateProfileLifecycleState> parse(String token) {
        return token == null ? Optional.empty() : Optional.ofNullable(STATES.get(token));
    }
}
