package spec.com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.key.InvalidKeyMetadataException;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyLifecycleTransitionRejectedException;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

public class KeyMetadataSpec extends KeyMetadataSpecSupport {
    public void it_preserves_generated_key_metadata_as_an_immutable_snapshot() {
        KmsKeyAlgorithm algorithm = KmsKeyAlgorithm.EC_P256;
        Set<KmsKeyUsage> suppliedUsages = new HashSet<>(Set.of(KmsKeyUsage.SIGN));
        String label = "code-signing-key";
        KeyLifecycleState state = KeyLifecycleState.ENABLED;
        KeyOrigin origin = KeyOrigin.GENERATED;
        Instant createdAt = Instant.parse("2026-07-12T12:00:00Z");

        shouldBeARecord();
        beConstructedWith(algorithm, suppliedUsages, label, state, origin, createdAt);
        algorithm().shouldReturn(algorithm);

        suppliedUsages.clear();

        usages().shouldReturn(Set.of(KmsKeyUsage.SIGN));
        label().shouldReturn(label);
        state().shouldReturn(state);
        origin().shouldReturn(origin);
        createdAt().shouldReturn(createdAt);
    }

    public void it_completes_audit_backed_activation_as_a_new_preserved_metadata_snapshot() {
        KmsKeyAlgorithm algorithm = KmsKeyAlgorithm.EC_P256;
        Set<KmsKeyUsage> usages = Set.of(KmsKeyUsage.SIGN);
        String label = "audit-backed-signing-key";
        KeyOrigin origin = KeyOrigin.GENERATED;
        Instant createdAt = Instant.parse("2026-07-13T08:30:00.123456789Z");
        KeyMetadata pendingAudit = new KeyMetadata(
                algorithm, usages, label, KeyLifecycleState.PENDING_AUDIT, origin, createdAt);

        KeyMetadata enabled = pendingAudit.completeAuditBackedActivation();

        shouldEqual(enabled == pendingAudit, false);
        shouldEqual(enabled.algorithm(), algorithm);
        shouldEqual(enabled.usages(), usages);
        shouldEqual(enabled.label(), label);
        shouldEqual(enabled.state(), KeyLifecycleState.ENABLED);
        shouldEqual(enabled.origin(), origin);
        shouldEqual(enabled.createdAt(), createdAt);
        shouldEqual(pendingAudit.state(), KeyLifecycleState.PENDING_AUDIT);

        KeyMetadata invalidSource = new KeyMetadata(
                algorithm, usages, label, KeyLifecycleState.ENABLED, origin, createdAt);
        try {
            invalidSource.completeAuditBackedActivation();
            throw new AssertionError("Expected metadata outside PENDING_AUDIT to reject audit-backed activation");
        } catch (KeyLifecycleTransitionRejectedException rejection) {
            shouldEqual(rejection.getMessage(),
                    "Key lifecycle transition from ENABLED to ENABLED is not permitted");
        }
    }

    public void it_completes_operator_disable_as_a_new_preserved_metadata_snapshot() {
        KmsKeyAlgorithm algorithm = KmsKeyAlgorithm.EC_P256;
        Set<KmsKeyUsage> usages = Set.of(KmsKeyUsage.SIGN);
        String label = "operator-disabled-signing-key";
        KeyOrigin origin = KeyOrigin.GENERATED;
        Instant createdAt = Instant.parse("2026-07-13T12:30:00.123456789Z");
        KeyMetadata enabled = new KeyMetadata(
                algorithm, usages, label, KeyLifecycleState.ENABLED, origin, createdAt);

        KeyMetadata disabled = enabled.completeOperatorDisable();

        shouldEqual(disabled == enabled, false);
        shouldEqual(disabled.algorithm(), algorithm);
        shouldEqual(disabled.usages(), usages);
        shouldEqual(disabled.label(), label);
        shouldEqual(disabled.state(), KeyLifecycleState.DISABLED);
        shouldEqual(disabled.origin(), origin);
        shouldEqual(disabled.createdAt(), createdAt);
        shouldEqual(enabled.state(), KeyLifecycleState.ENABLED);

        for (KeyLifecycleState invalidState : Set.of(
                KeyLifecycleState.PENDING_AUDIT, KeyLifecycleState.DISABLED)) {
            KeyMetadata invalidSource = new KeyMetadata(
                    algorithm, usages, label, invalidState, origin, createdAt);
            try {
                invalidSource.completeOperatorDisable();
                throw new AssertionError("Expected metadata outside ENABLED to reject operator disable");
            } catch (KeyLifecycleTransitionRejectedException rejection) {
                shouldEqual(rejection.getMessage(),
                        "Key lifecycle transition from " + invalidState + " to DISABLED is not permitted");
            }
        }
    }

    public void it_begins_terminal_destruction_as_a_new_preserved_metadata_snapshot() {
        KmsKeyAlgorithm algorithm = KmsKeyAlgorithm.EC_P256;
        Set<KmsKeyUsage> usages = Set.of(KmsKeyUsage.SIGN);
        String label = "terminal-destruction-signing-key";
        KeyOrigin origin = KeyOrigin.GENERATED;
        Instant createdAt = Instant.parse("2026-07-13T16:45:00.123456789Z");

        for (KeyLifecycleState permittedState : Set.of(
                KeyLifecycleState.ENABLED, KeyLifecycleState.DISABLED)) {
            KeyMetadata source = new KeyMetadata(
                    algorithm, usages, label, permittedState, origin, createdAt);

            KeyMetadata destroying = source.beginTerminalDestruction();

            shouldEqual(destroying == source, false);
            shouldEqual(destroying.algorithm(), algorithm);
            shouldEqual(destroying.usages(), usages);
            shouldEqual(destroying.label(), label);
            shouldEqual(destroying.state(), KeyLifecycleState.DESTROYING);
            shouldEqual(destroying.origin(), origin);
            shouldEqual(destroying.createdAt(), createdAt);
            shouldEqual(source.state(), permittedState);
        }

        for (KeyLifecycleState rejectedState : Set.of(
                KeyLifecycleState.PENDING_AUDIT,
                KeyLifecycleState.DESTROYING,
                KeyLifecycleState.DESTROYED)) {
            KeyMetadata rejectedSource = new KeyMetadata(
                    algorithm, usages, label, rejectedState, origin, createdAt);
            try {
                rejectedSource.beginTerminalDestruction();
                throw new AssertionError("Expected metadata outside ENABLED or DISABLED to reject terminal destruction");
            } catch (KeyLifecycleTransitionRejectedException rejection) {
                shouldEqual(rejection.getMessage(),
                        "Key lifecycle transition from " + rejectedState + " to DESTROYING is not permitted");
            }
        }
    }

    public void it_permits_content_signing_only_for_a_usable_key_with_sign_usage() {
        KmsKeyAlgorithm algorithm = KmsKeyAlgorithm.EC_P256;
        String label = "content-signing-key";
        KeyOrigin origin = KeyOrigin.GENERATED;
        Instant createdAt = Instant.parse("2026-07-14T09:00:00Z");

        KeyMetadata enabledSigningKey = new KeyMetadata(
                algorithm, Set.of(KmsKeyUsage.SIGN), label, KeyLifecycleState.ENABLED, origin, createdAt);
        shouldEqual(enabledSigningKey.permitsContentSigning(), true);

        KeyMetadata enabledEncryptionKey = new KeyMetadata(
                KmsKeyAlgorithm.AES_256, Set.of(KmsKeyUsage.ENCRYPT),
                label, KeyLifecycleState.ENABLED, origin, createdAt);
        shouldEqual(enabledEncryptionKey.permitsContentSigning(), false);

        for (KeyLifecycleState nonUsableState : KeyLifecycleState.values()) {
            if (!nonUsableState.permitsCryptographicUse()) {
                KeyMetadata nonUsableSigningKey = new KeyMetadata(
                        algorithm, Set.of(KmsKeyUsage.SIGN), label, nonUsableState, origin, createdAt);
                shouldEqual(nonUsableSigningKey.permitsContentSigning(), false);
            }
        }
    }

    public void it_accepts_empty_usages_as_an_immutable_least_capability_state_across_lifecycle_copies() {
        Set<KmsKeyUsage> suppliedUsages = new HashSet<>();
        String label = "least-capability-key";
        KeyOrigin origin = KeyOrigin.GENERATED;
        Instant createdAt = Instant.parse("2026-07-17T08:00:00Z");
        KeyMetadata pendingAudit = new KeyMetadata(
                KmsKeyAlgorithm.EC_P256, suppliedUsages,
                label, KeyLifecycleState.PENDING_AUDIT, origin, createdAt);

        suppliedUsages.add(KmsKeyUsage.SIGN);

        KeyMetadata enabled = pendingAudit.completeAuditBackedActivation();
        KeyMetadata disabled = enabled.completeOperatorDisable();
        KeyMetadata destroying = disabled.beginTerminalDestruction();
        KeyMetadata destroyed = destroying.completeTerminalDestruction();

        for (KeyMetadata metadata : Set.of(pendingAudit, enabled, disabled, destroying, destroyed)) {
            shouldEqual(metadata.usages(), Set.of());
            shouldEqual(metadata.permitsContentSigning(), false);
            shouldEqual(metadata.permitsEncryption(), false);
            shouldEqual(metadata.permitsDecryption(), false);
        }

        KeyMetadata enabledAes = new KeyMetadata(
                KmsKeyAlgorithm.AES_256, Set.of(),
                label, KeyLifecycleState.ENABLED, origin, createdAt);
        shouldEqual(enabledAes.permitsContentSigning(), false);
        shouldEqual(enabledAes.permitsEncryption(), false);
        shouldEqual(enabledAes.permitsDecryption(), false);
    }

    public void it_accepts_verify_signature_usage_for_ec_algorithms() {
        String label = "ec-verify-key";
        KeyOrigin origin = KeyOrigin.GENERATED;
        Instant createdAt = Instant.parse("2026-07-14T10:00:00Z");

        // EC P-256 with VERIFY_SIGNATURE alone should be accepted
        KeyMetadata verifyOnlyEcP256 = new KeyMetadata(
                KmsKeyAlgorithm.EC_P256, Set.of(KmsKeyUsage.VERIFY_SIGNATURE),
                label, KeyLifecycleState.ENABLED, origin, createdAt);
        shouldEqual(verifyOnlyEcP256.algorithm(), KmsKeyAlgorithm.EC_P256);
        shouldEqual(verifyOnlyEcP256.usages(), Set.of(KmsKeyUsage.VERIFY_SIGNATURE));

        // EC P-256 with both SIGN and VERIFY_SIGNATURE should be accepted
        KeyMetadata signAndVerifyEcP256 = new KeyMetadata(
                KmsKeyAlgorithm.EC_P256, Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE),
                label, KeyLifecycleState.ENABLED, origin, createdAt);
        shouldEqual(signAndVerifyEcP256.algorithm(), KmsKeyAlgorithm.EC_P256);
        shouldEqual(signAndVerifyEcP256.usages(), Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE));

        // EC P-384 with VERIFY_SIGNATURE should be accepted
        KeyMetadata verifyOnlyEcP384 = new KeyMetadata(
                KmsKeyAlgorithm.EC_P384, Set.of(KmsKeyUsage.VERIFY_SIGNATURE),
                label, KeyLifecycleState.ENABLED, origin, createdAt);
        shouldEqual(verifyOnlyEcP384.algorithm(), KmsKeyAlgorithm.EC_P384);
        shouldEqual(verifyOnlyEcP384.usages(), Set.of(KmsKeyUsage.VERIFY_SIGNATURE));

        // EC P-521 with VERIFY_SIGNATURE should be accepted
        KeyMetadata verifyOnlyEcP521 = new KeyMetadata(
                KmsKeyAlgorithm.EC_P521, Set.of(KmsKeyUsage.VERIFY_SIGNATURE),
                label, KeyLifecycleState.ENABLED, origin, createdAt);
        shouldEqual(verifyOnlyEcP521.algorithm(), KmsKeyAlgorithm.EC_P521);
        shouldEqual(verifyOnlyEcP521.usages(), Set.of(KmsKeyUsage.VERIFY_SIGNATURE));

        // EC with VERIFY_SIGNATURE alone does not permit content signing
        shouldEqual(verifyOnlyEcP256.permitsContentSigning(), false);
        // EC with both SIGN and VERIFY_SIGNATURE permits content signing
        shouldEqual(signAndVerifyEcP256.permitsContentSigning(), true);
    }

    public void it_enforces_algorithm_compatible_usages_and_independent_intrinsic_eligibility() {
        String label = "data-encryption-key";
        KeyOrigin origin = KeyOrigin.GENERATED;
        Instant createdAt = Instant.parse("2026-07-17T00:00:00Z");

        KeyMetadata encryptOnly = new KeyMetadata(
                KmsKeyAlgorithm.AES_256, Set.of(KmsKeyUsage.ENCRYPT),
                label, KeyLifecycleState.ENABLED, origin, createdAt);
        shouldEqual(encryptOnly.permitsEncryption(), true);
        shouldEqual(encryptOnly.permitsDecryption(), false);
        shouldEqual(encryptOnly.permitsContentSigning(), false);

        KeyMetadata decryptOnly = new KeyMetadata(
                KmsKeyAlgorithm.AES_256, Set.of(KmsKeyUsage.DECRYPT),
                label, KeyLifecycleState.ENABLED, origin, createdAt);
        shouldEqual(decryptOnly.permitsEncryption(), false);
        shouldEqual(decryptOnly.permitsDecryption(), true);

        KeyMetadata encryptAndDecrypt = new KeyMetadata(
                KmsKeyAlgorithm.AES_256, Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT),
                label, KeyLifecycleState.ENABLED, origin, createdAt);
        shouldEqual(encryptAndDecrypt.permitsEncryption(), true);
        shouldEqual(encryptAndDecrypt.permitsDecryption(), true);

        for (KeyLifecycleState nonUsableState : KeyLifecycleState.values()) {
            if (!nonUsableState.permitsCryptographicUse()) {
                KeyMetadata nonUsableAesKey = new KeyMetadata(
                        KmsKeyAlgorithm.AES_256, Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT),
                        label, nonUsableState, origin, createdAt);
                shouldEqual(nonUsableAesKey.permitsEncryption(), false);
                shouldEqual(nonUsableAesKey.permitsDecryption(), false);
            }
        }

        Runnable[] invalidMetadata = {
                () -> new KeyMetadata(null, Set.of(KmsKeyUsage.SIGN),
                        label, KeyLifecycleState.ENABLED, origin, createdAt),
                () -> new KeyMetadata(KmsKeyAlgorithm.EC_P256, null,
                        label, KeyLifecycleState.ENABLED, origin, createdAt),
                () -> new KeyMetadata(KmsKeyAlgorithm.EC_P256, Set.of(KmsKeyUsage.ENCRYPT),
                        label, KeyLifecycleState.ENABLED, origin, createdAt),
                () -> new KeyMetadata(KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.DECRYPT),
                        label, KeyLifecycleState.ENABLED, origin, createdAt),
                () -> new KeyMetadata(KmsKeyAlgorithm.AES_256, Set.of(KmsKeyUsage.SIGN),
                        label, KeyLifecycleState.ENABLED, origin, createdAt),
                () -> new KeyMetadata(KmsKeyAlgorithm.AES_256,
                        Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.SIGN),
                        label, KeyLifecycleState.ENABLED, origin, createdAt),
                () -> new KeyMetadata(KmsKeyAlgorithm.EC_P256, Set.of(KmsKeyUsage.SIGN),
                        null, KeyLifecycleState.ENABLED, origin, createdAt),
                () -> new KeyMetadata(KmsKeyAlgorithm.EC_P256, Set.of(KmsKeyUsage.SIGN),
                        label, null, origin, createdAt),
                () -> new KeyMetadata(KmsKeyAlgorithm.EC_P256, Set.of(KmsKeyUsage.SIGN),
                        label, KeyLifecycleState.ENABLED, null, createdAt),
                () -> new KeyMetadata(KmsKeyAlgorithm.EC_P256, Set.of(KmsKeyUsage.SIGN),
                        label, KeyLifecycleState.ENABLED, origin, null)
        };

        for (Runnable invalidConstruction : invalidMetadata) {
            try {
                invalidConstruction.run();
                throw new AssertionError("Expected invalid key metadata to be rejected");
            } catch (InvalidKeyMetadataException rejection) {
                shouldEqual(rejection.code(), "INVALID_KEY_METADATA");
                shouldEqual(rejection.getMessage(),
                        "KeyMetadata requires non-null components and usages compatible with its algorithm");
            }
        }
    }

    public void it_completes_terminal_destruction_as_a_new_preserved_metadata_snapshot() {
        KmsKeyAlgorithm algorithm = KmsKeyAlgorithm.EC_P256;
        Set<KmsKeyUsage> usages = Set.of(KmsKeyUsage.SIGN);
        String label = "terminally-destroyed-signing-key";
        KeyOrigin origin = KeyOrigin.GENERATED;
        Instant createdAt = Instant.parse("2026-07-13T18:30:00.123456789Z");
        KeyMetadata destroying = new KeyMetadata(
                algorithm, usages, label, KeyLifecycleState.DESTROYING, origin, createdAt);

        KeyMetadata destroyed = destroying.completeTerminalDestruction();

        shouldEqual(destroyed == destroying, false);
        shouldEqual(destroyed.algorithm(), algorithm);
        shouldEqual(destroyed.usages(), usages);
        shouldEqual(destroyed.label(), label);
        shouldEqual(destroyed.state(), KeyLifecycleState.DESTROYED);
        shouldEqual(destroyed.origin(), origin);
        shouldEqual(destroyed.createdAt(), createdAt);
        shouldEqual(destroying.state(), KeyLifecycleState.DESTROYING);

        for (KeyLifecycleState rejectedState : new KeyLifecycleState[] {
                KeyLifecycleState.ENABLED,
                KeyLifecycleState.PENDING_AUDIT,
                KeyLifecycleState.DISABLED,
                KeyLifecycleState.DESTROYED
        }) {
            KeyMetadata rejectedSource = new KeyMetadata(
                    algorithm, usages, label, rejectedState, origin, createdAt);
            try {
                rejectedSource.completeTerminalDestruction();
                throw new AssertionError("Expected metadata outside DESTROYING to reject destruction completion");
            } catch (KeyLifecycleTransitionRejectedException rejection) {
                shouldEqual(rejection.getMessage(),
                        "Key lifecycle transition from " + rejectedState + " to DESTROYED is not permitted");
            }
        }
    }
}
