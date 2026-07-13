package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;

/** Provider-neutral boundary for restart recovery of one known committed custody handle. */
public interface RecoverableKeyCustodyPort {
    RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle);
}
