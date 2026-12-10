package com.magrathea.trustengine.application.kms.encryption.profile;

import com.magrathea.trustengine.application.kms.encryption.DecryptContentUseCase;
import com.magrathea.trustengine.application.kms.encryption.EncryptContentUseCase;
import com.magrathea.trustengine.application.kms.encryption.profile.AesContentProfile.Operation;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import java.util.Arrays;
import java.util.Objects;

/**
 * Resolves the managed scheme before entering the existing policy, lifecycle and audit boundaries.
 * Traceability: REQ-PLATFORM-CRYPTO-PROFILE-001, features/platform/cryptographic-operation-profiles.feature.
 */
public final class ProfiledAesContentUseCase {
    private final AesContentProfiles profiles;
    private final EncryptContentUseCase encryption;
    private final DecryptContentUseCase decryption;

    public ProfiledAesContentUseCase(AesContentProfiles profiles, EncryptContentUseCase encryption,
            DecryptContentUseCase decryption) {
        this.profiles = Objects.requireNonNull(profiles, "profiles");
        this.encryption = Objects.requireNonNull(encryption, "encryption");
        this.decryption = Objects.requireNonNull(decryption, "decryption");
    }

    public AesContentReceipt encrypt(String caller, PolicyEvaluationId evaluation, KeyHandle key,
            String expectedRevision, byte[] plaintext) {
        var profile = select(key, expectedRevision, Operation.ENCRYPT);
        return new AesContentReceipt(encryption.execute(new EncryptContentUseCase.Request(caller, evaluation,
                key, profile.scheme(), plaintext)), profile.revision());
    }

    public AesContentReceipt decrypt(String caller, PolicyEvaluationId evaluation, KeyHandle key,
            String expectedRevision, byte[] envelope) {
        var profile = select(key, expectedRevision, Operation.DECRYPT);
        byte[] plaintext = decryption.execute(new DecryptContentUseCase.Request(caller, evaluation,
                key, profile.scheme(), envelope));
        try {
            return new AesContentReceipt(plaintext, profile.revision());
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    private AesContentProfile select(KeyHandle key, String expectedRevision, Operation operation) {
        var profile = profiles.selectedFor(key)
                .filter(selected -> expectedRevision == null || selected.revision().equals(expectedRevision))
                .orElseThrow(() -> new AesProfileException(AesProfileException.Reason.PROFILE_UNAVAILABLE));
        if (!profile.operations().contains(operation)) {
            throw new AesProfileException(AesProfileException.Reason.OPERATION_NOT_PERMITTED);
        }
        return profile;
    }
}
