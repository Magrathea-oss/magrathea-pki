package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
/** Provider-neutral ordinary key-list entry containing identity and complete metadata. */
public record KeyListEntry(KeyHandle keyHandle, KeyMetadata metadata) {
}
