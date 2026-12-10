package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import java.util.List;

import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
/**
 * Applies the common lifecycle usability gate to provider-neutral client key access.
 *
 * <p>Traceability: REQ-KMS-KEY-LIFECYCLE-004, REQ-KMS-KEY-LIFECYCLE-005,
 * REQ-KMS-PLAINTEXT-CUSTODY-011, and REQ-KMS-PLAINTEXT-CUSTODY-012;
 * {@code features/kms/key-lifecycle.feature} and
 * {@code features/kms/restricted-plaintext-custody.feature}; ARC42 requirements appendix,
 * KMS Key Lifecycle Management and Restricted Plaintext Custody.</p>
 */
public final class KeyClientAccessUseCase {
    private final RecoverableKeyCustodyPort custodyPort;
    private final KeyUseAdmissionPort admissionPort;

    public KeyClientAccessUseCase(RecoverableKeyCustodyPort custodyPort) {
        this(custodyPort, new InProcessKeyUseAdmissionCoordinator());
    }

    public KeyClientAccessUseCase(
            RecoverableKeyCustodyPort custodyPort,
            KeyUseAdmissionPort admissionPort) {
        this.custodyPort = custodyPort;
        this.admissionPort = admissionPort;
    }

    /** Returns ordinary-list entries without defining a client-visible ordering guarantee. */
    public List<KeyListEntry> listKeys() {
        return custodyPort.recoverAllCommitted().stream()
                .filter(recovered -> recovered.metadata().state().permitsCryptographicUse())
                .map(recovered -> new KeyListEntry(recovered.keyHandle(), recovered.metadata()))
                .toList();
    }

    public boolean isVisibleInOrdinaryKeyList(KeyHandle keyHandle) {
        return custodyPort.recoverCommitted(keyHandle).metadata().state().permitsCryptographicUse();
    }

    /** Returns complete metadata for one usable key selected by its opaque handle. */
    public KeyMetadata readMetadata(KeyHandle keyHandle) {
        RecoveredCustodiedKey recovered = custodyPort.recoverCommitted(keyHandle);
        requireCryptographicUse(recovered);
        return recovered.metadata();
    }

    /** Returns the public-key protocol document for an enabled asymmetric key. */
    public byte[] readSubjectPublicKeyInfo(KeyHandle keyHandle) {
        var recovered = custodyPort.recoverCommitted(keyHandle);
        requireCryptographicUse(recovered);
        return recovered.subjectPublicKeyInfo();
    }

    public void authorizeDirectRead(KeyHandle keyHandle) {
        readMetadata(keyHandle);
    }

    public void authorizeCryptographicUse(KeyHandle keyHandle) {
        try (KeyUseAdmissionPort.Admission ignored = acquireCryptographicUseAdmission(keyHandle)) {
            // Authorization-only callers release the admission before returning.
        }
    }

    /** Holds provider-neutral admission until the caller has released every usable capability. */
    public KeyUseAdmissionPort.Admission acquireCryptographicUseAdmission(KeyHandle keyHandle) {
        KeyUseAdmissionPort.Admission admission = admissionPort.admitCryptographicUse(keyHandle);
        try {
            requireCryptographicUse(custodyPort.recoverCommitted(keyHandle));
            return admission;
        } catch (RuntimeException failure) {
            admission.close();
            throw failure;
        }
    }

    private static void requireCryptographicUse(RecoveredCustodiedKey recovered) {
        if (!recovered.metadata().state().permitsCryptographicUse()) {
            throw new KeyNotUsableException(recovered.keyHandle(), recovered.metadata().state());
        }
    }
}
