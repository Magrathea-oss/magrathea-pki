package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Objects;

import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionPort;
/** Required lifecycle-admission boundary for AES providers that do not reserve MAGNONCE values. */
public final class LifecycleAdmittedAesProviderEntry
        implements LifecycleAdmittedAesProviderEntryPort {
    private final KeyUseAdmissionPort admissionPort;
    private final AesProviderEntryPort delegate;

    public LifecycleAdmittedAesProviderEntry(
            KeyUseAdmissionPort admissionPort, AesProviderEntryPort delegate) {
        this.admissionPort = Objects.requireNonNull(admissionPort, "admissionPort");
        this.delegate = Objects.requireNonNull(delegate, "delegate");
        if (delegate instanceof LifecycleAdmittedAesProviderEntryPort) {
            throw new IllegalArgumentException(
                    "An already lifecycle-admitted provider boundary must not be wrapped");
        }
    }

    @Override
    public KeyUseAdmissionPort keyUseAdmissionPort() {
        return admissionPort;
    }

    @Override
    public void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
        enter(keyHandle, () -> delegate.enterEncrypt(keyHandle, encryptionScheme));
    }

    @Override
    public void enterDecrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
        enter(keyHandle, () -> delegate.enterDecrypt(keyHandle, encryptionScheme));
    }

    private void enter(KeyHandle keyHandle, Runnable providerInvocation) {
        KeyHandle exactHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(providerInvocation, "providerInvocation");
        try (KeyUseAdmissionPort.Admission ignored =
                admissionPort.admitCryptographicUse(exactHandle)) {
            providerInvocation.run();
        }
    }
}
