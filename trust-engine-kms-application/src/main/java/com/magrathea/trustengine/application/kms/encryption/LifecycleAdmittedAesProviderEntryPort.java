package com.magrathea.trustengine.application.kms.encryption;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionPort;

/**
 * AES provider boundary that owns the authoritative lifecycle-admission lease.
 *
 * <p>Lifecycle closure must derive its drain coordinator from this boundary rather than accept an
 * independently composed coordinator.</p>
 */
public interface LifecycleAdmittedAesProviderEntryPort extends AesProviderEntryPort {
    KeyUseAdmissionPort keyUseAdmissionPort();
}
