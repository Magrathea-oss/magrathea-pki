package com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.key.KeyHandle;

public record NonceAuthority(KeyHandle keyHandle, NonceFixedField fixedField) {

    public NonceAuthority {
        if (keyHandle == null || fixedField == null) {
            throw new InvalidNonceAuthorityException();
        }
    }
}
