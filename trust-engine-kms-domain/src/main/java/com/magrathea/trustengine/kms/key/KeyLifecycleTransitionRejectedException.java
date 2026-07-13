package com.magrathea.trustengine.kms.key;

public final class KeyLifecycleTransitionRejectedException extends IllegalStateException {
    KeyLifecycleTransitionRejectedException(KeyLifecycleState source, KeyLifecycleState target) {
        super("Key lifecycle transition from " + source + " to " + target + " is not permitted");
    }
}
