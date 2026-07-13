package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyMetadata;

/** Provider-neutral boundary that generates a key and retains its private material in custody. */
public interface KeyCustodyPort {
    CustodiedKey generateAndStore(KeyMetadata metadata);
}
