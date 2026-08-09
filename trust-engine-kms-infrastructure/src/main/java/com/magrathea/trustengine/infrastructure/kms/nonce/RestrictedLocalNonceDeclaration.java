package com.magrathea.trustengine.infrastructure.kms.nonce;

import java.util.Set;

/** Explicitly bounded assurance declaration for Nonce Authority v1. */
public record RestrictedLocalNonceDeclaration(
        String supportedGuarantee, Set<NonClaim> nonClaims) {
    public static final String BOUNDED_GUARANTEE =
            "ONE_PROCESS_OWNER_ONLY_HOST_LOCAL_RENAME_AUTHORITY";

    public RestrictedLocalNonceDeclaration {
        if (!BOUNDED_GUARANTEE.equals(supportedGuarantee)) {
            throw new IllegalArgumentException("Unsupported Nonce Authority guarantee");
        }
        nonClaims = Set.copyOf(nonClaims);
    }

    public static RestrictedLocalNonceDeclaration exact() {
        return new RestrictedLocalNonceDeclaration(
                BOUNDED_GUARANTEE, Set.of(NonClaim.values()));
    }

    public enum NonClaim {
        UUID_NONCE_MEANING,
        UUID_KEY_MEANING,
        UUID_LIFECYCLE_MEANING,
        UUID_POLICY_OR_AUDIT_MEANING,
        RESERVATION_HISTORY,
        MIGRATION,
        MULTI_PROCESS,
        MULTI_NODE,
        CROSS_HOST,
        NFS_OR_SHARED_FILESYSTEM,
        ACTIVE_STANDBY_OR_FAILOVER,
        DISTRIBUTED_ALLOCATION,
        HOSTILE_OR_PRIVILEGED_WRITER,
        ROLLBACK_SNAPSHOT_CLONE_BACKUP_RESTORE,
        EXACT_RESULT_OR_RESPONSE_LOSS_REPLAY,
        VALID_ENVELOPE_ANTI_REPLAY,
        HSM,
        FIPS,
        ASSURANCE,
        COMPLIANCE
    }
}
