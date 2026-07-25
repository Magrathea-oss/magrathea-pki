package com.magrathea.trustengine.application.kms.custody;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
/** Provider-neutral boundary that generates a key and durably retains its custody state. */
public interface KeyCustodyPort {
    CustodiedKey generateAndStore(KeyMetadata metadata);

    void commitMetadataTransition(KeyHandle keyHandle, KeyMetadata metadata);
}
