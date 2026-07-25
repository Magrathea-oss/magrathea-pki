package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.policy.PolicySnapshot;
/** Supplies the one trusted immutable policy snapshot pinned for a new evaluation. */
@FunctionalInterface
public interface ActivePolicySnapshotPort {
    PolicySnapshot readActiveSnapshot();
}
