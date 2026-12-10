package com.magrathea.trustengine.application.kms.kem;

import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.kem.KemException.Reason;
import com.magrathea.trustengine.application.kms.kem.KemProfile.Operation;
import com.magrathea.trustengine.application.kms.lifecycle.KeyClientAccessUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUsageDeniedException;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.function.BiFunction;

/** Selected-profile ML-KEM boundary. See REQ-KMS-PQC-KEM-001 in the requirements appendix. */
public final class ProfiledKemUseCase {
    private final KemProfiles profiles;
    private final KemAuthorization authorization;
    private final KeyClientAccessUseCase keyAccess;
    private final RecoverableKeyCustodyPort custody;
    private final KemProviderPort provider;

    public ProfiledKemUseCase(KemProfiles profiles, KemAuthorization authorization, KeyClientAccessUseCase keyAccess,
            RecoverableKeyCustodyPort custody, KemProviderPort provider) {
        this.profiles = profiles;
        this.authorization = authorization;
        this.keyAccess = keyAccess;
        this.custody = custody;
        this.provider = provider;
    }

    public Result<KemProviderPort.Encapsulation> encapsulate(String caller, KeyHandle key, String revision) {
        return apply(caller, key, revision, Operation.ENCAPSULATE,
                (profile, recovered) -> provider.encapsulate(profile.algorithm(), recovered.subjectPublicKeyInfo()));
    }

    public Result<KemSecret> decapsulate(String caller, KeyHandle key, String revision, byte[] ciphertext) {
        return apply(caller, key, revision, Operation.DECAPSULATE, (profile, recovered) -> {
            if (ciphertext == null || ciphertext.length != profile.ciphertextBytes()) {
                throw new KemException(Reason.INVALID_ENCAPSULATION);
            }
            return provider.decapsulate(key, profile.algorithm(), ciphertext.clone());
        });
    }

    private <T extends AutoCloseable> Result<T> apply(String caller, KeyHandle key, String revision, Operation operation,
            BiFunction<KemProfile, RecoveredCustodiedKey, T> action) {
        var profile = profiles.selectedFor(key).filter(selected -> selected.revision().equals(revision))
                .orElseThrow(() -> new KemException(Reason.PROFILE_UNAVAILABLE));
        if (caller == null || caller.isBlank() || !profile.operations().contains(operation)
                || !authorization.permits(caller, key, operation, profile)) {
            throw new KemException(Reason.PROFILE_DENIED);
        }
        try (var admission = keyAccess.acquireCryptographicUseAdmission(key)) {
            var recovered = custody.recoverCommitted(key);
            var metadata = recovered.metadata();
            if (metadata.algorithm() != profile.algorithm()) throw new KemException(Reason.INCOMPATIBLE_KEY);
            if (!metadata.usages().contains(operation.usage())) throw new KeyUsageDeniedException(key, operation.usage());
            return new Result<>(profile.revision(), action.apply(profile, recovered));
        }
    }

    /** Evidence paired with caller-owned ephemeral output. */
    public record Result<T extends AutoCloseable>(String profileRevision, T output) implements AutoCloseable {
        @Override public void close() throws Exception { output.close(); }
    }
}
