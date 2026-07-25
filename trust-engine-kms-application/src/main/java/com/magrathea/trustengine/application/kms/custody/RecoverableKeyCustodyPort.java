package com.magrathea.trustengine.application.kms.custody;

import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.List;
/** Provider-neutral boundary for restart recovery of committed custody identities. */
public interface RecoverableKeyCustodyPort {
    RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle);

    /** Returns the latest committed identity for every handle without defining client-list order. */
    List<RecoveredCustodiedKey> recoverAllCommitted();
}
