package com.magrathea.trustengine.infrastructure.kms.lifecycle;

import java.util.Arrays;

record DestructionMaterial(byte[] materialDigest, MaterialKind materialKind) {
    DestructionMaterial {
        materialDigest = materialDigest.clone();
    }

    @Override
    public byte[] materialDigest() {
        return materialDigest.clone();
    }
}
