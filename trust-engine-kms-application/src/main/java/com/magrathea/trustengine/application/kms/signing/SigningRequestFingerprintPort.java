package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;

/** Infrastructure boundary for canonical request encoding and keyed fingerprint calculation. */
public interface SigningRequestFingerprintPort {
    SigningRequestFingerprint calculate(
            SigningOperationId operationId,
            String callerIdentity,
            KeyHandle keyHandle,
            KmsKeyAlgorithm algorithm,
            SigningOperationKind operationKind,
            SigningScheme signingScheme,
            byte[] content,
            byte[] requestBindingKey);

    default SigningRequestFingerprint calculateProfiled(
            SigningOperationId operationId, String callerIdentity, KeyHandle keyHandle,
            KmsKeyAlgorithm algorithm, SigningOperationKind operationKind, SigningScheme signingScheme,
            byte[] content, byte[] requestBindingKey, String profileRevision) {
        throw new UnsupportedOperationException("The selected adapter cannot bind a signing profile");
    }
}
