package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;

/** Provider-neutral boundary that generates a key and retains its private material in custody. */
public interface KeyCustodyPort {
    CustodiedKey generateAndStore(KmsKeyAlgorithm algorithm);
}
