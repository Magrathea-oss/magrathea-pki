package com.magrathea.trustengine.application.x509.ca.authority;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import reactor.core.publisher.Mono;

/** Current PKI authority state, indexed by the domain CA identity. */
public interface PrivateAuthorityRepository {
    Mono<RegisteredAuthority> find(CaId id);

    /** Inserts a first registration atomically. An existing identity is never replaced. */
    Mono<RegisteredAuthority> register(RegisteredAuthority authority);
}
