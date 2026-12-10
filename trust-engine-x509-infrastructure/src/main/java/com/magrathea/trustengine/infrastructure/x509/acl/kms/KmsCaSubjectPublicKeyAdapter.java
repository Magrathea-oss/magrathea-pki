package com.magrathea.trustengine.infrastructure.x509.acl.kms;

import com.magrathea.trustengine.application.kms.key.KeyHandleAdmissionPort;
import com.magrathea.trustengine.application.kms.lifecycle.KeyClientAccessUseCase;
import com.magrathea.trustengine.application.x509.ca.hierarchy.CaSubjectPublicKeyPort;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;

/** Resolves a PKI signing reference through Key Management's public-key access boundary. */
public final class KmsCaSubjectPublicKeyAdapter implements CaSubjectPublicKeyPort {
    private final KeyHandleAdmissionPort handles;
    private final KeyClientAccessUseCase keys;
    private final Scheduler worker;

    public KmsCaSubjectPublicKeyAdapter(KeyHandleAdmissionPort handles, KeyClientAccessUseCase keys, Scheduler worker) {
        this.handles = handles;
        this.keys = keys;
        this.worker = worker;
    }

    @Override
    public Mono<byte[]> subjectPublicKeyInfo(SigningKeyReference reference) {
        return Mono.fromCallable(() -> keys.readSubjectPublicKeyInfo(handles.admit(reference.value())))
                .filter(bytes -> bytes.length > 0)
                .subscribeOn(worker);
    }
}
