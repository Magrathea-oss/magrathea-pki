package com.magrathea.trustengine.application.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.Sha256PrehashedDigest;
/**
 * Outbound provider-neutral boundary for raw signing of a domain-validated SHA-256 digest.
 *
 * <p>The adapter receives the validated digest value and must not hash it again. Traceability:
 * REQ-KMS-SIGNING-006; {@code features/kms/key-signing.feature}.</p>
 */
@FunctionalInterface
public interface PrehashedSigningProviderPort {
    byte[] signPrehashed(
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            Sha256PrehashedDigest digest);
}
