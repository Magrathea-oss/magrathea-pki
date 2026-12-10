package com.magrathea.trustengine.application.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleState;
import java.util.Optional;

/** Parses exact certificate-profile manifest state tokens at the application boundary. */
@FunctionalInterface
public interface CertificateProfileLifecycleStateTokenParserPort {
    Optional<CertificateProfileLifecycleState> parse(String token);
}
