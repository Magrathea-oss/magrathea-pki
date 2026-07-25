package com.magrathea.trustengine.application.kms.custody;

import com.magrathea.trustengine.kms.key.KeyHandle;
public record CustodiedKey(KeyHandle keyHandle, byte[] subjectPublicKeyInfo) {
    public CustodiedKey {
        subjectPublicKeyInfo = subjectPublicKeyInfo.clone();
    }

    @Override
    public byte[] subjectPublicKeyInfo() {
        return subjectPublicKeyInfo.clone();
    }
}
