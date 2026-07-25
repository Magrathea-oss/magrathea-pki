package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
/** Read-only evidence for one key's durable admission state and matching audit event. */
public record PendingKeyAdmissionReport(
        KeyHandle keyHandle,
        KeyLifecycleState lifecycleState,
        boolean matchingKeyCreatedEventExists) {
}
