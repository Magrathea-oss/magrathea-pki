package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;

/** Admits an untrusted textual key handle before application operations begin. */
@FunctionalInterface
public interface KeyHandleAdmissionPort {
    KeyHandle admit(String token);
}
