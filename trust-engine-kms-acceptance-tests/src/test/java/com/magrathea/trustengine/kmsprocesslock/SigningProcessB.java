package com.magrathea.trustengine.kmsprocesslock;

import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.apiadapter.kms.KmsAcceptanceUseCaseFactory;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.signing.SigningJournalLockUnavailableException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalSigningAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalAuditedSigningProtocolLockAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalSigningResultJournalAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;

/** Independent JVM fixture that invokes the production audited-signing coordinator as process B. */
public final class SigningProcessB {
    private static final int EXPECTED_LOCK_REFUSAL_EXIT = 23;

    private SigningProcessB() {
    }

    public static void main(String[] arguments) {
        if (arguments.length != 10) {
            throw new IllegalArgumentException("Ten process-B fixture arguments are required");
        }

        Path custodyDirectory = Path.of(arguments[0]);
        Path journalDirectory = Path.of(arguments[1]);
        Path signingOutboxDirectory = Path.of(arguments[2]);
        Path lockDirectory = Path.of(arguments[3]);
        Path encryptionKeyPath = Path.of(arguments[4]);
        Path requestBindingKeyPath = Path.of(arguments[5]);
        SigningResultJournalKeyProvider keyProvider = new ExternalProcessKeyProvider(
                arguments[6], encryptionKeyPath, requestBindingKeyPath);
        SigningOperationId operationId = new SigningOperationId(arguments[7]);
        KeyHandle keyHandle = new KeyHandle(arguments[8]);
        byte[] content = arguments[9].getBytes(StandardCharsets.UTF_8);
        int[] authorizations = {0};
        int[] providerInvocations = {0};

        long pid = ProcessHandle.current().pid();
        long parentPid = ProcessHandle.current().parent().orElseThrow().pid();
        System.out.println("PROCESS_B_PID=" + pid);
        System.out.println("PROCESS_B_PARENT_PID=" + parentPid);

        PlainFileKeyStoreAdapter custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                new PlainFileKeyStoreConfiguration(
                        custodyDirectory,
                        true,
                        PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                        ProcessHandle.current().info().user().orElseThrow()),
                () -> "unused-process-b-key-handle",
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        RestrictedLocalSigningResultJournalAdapter journal =
                new RestrictedLocalSigningResultJournalAdapter(journalDirectory, keyProvider);
        RestrictedLocalSigningAuditOutboxAdapter audit =
                new RestrictedLocalSigningAuditOutboxAdapter(signingOutboxDirectory);
        JcaContentSigningAdapter jcaProvider = new JcaContentSigningAdapter(custody);
        AuditedSignContentUseCase coordinator = KmsAcceptanceUseCaseFactory.auditedSigning(
                (caller, requestedHandle) -> authorizations[0]++,
                custody,
                keyProvider,
                journal,
                audit,
                (requestedHandle, algorithm, exactContent) -> {
                    providerInvocations[0]++;
                    return jcaProvider.signContent(requestedHandle, algorithm, exactContent);
                },
                new RestrictedLocalAuditedSigningProtocolLockAdapter(lockDirectory),
                Clock.systemUTC());

        try {
            coordinator.signContent(
                    "certificate-service-process-b",
                    operationId,
                    keyHandle,
                    ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                    content);
            System.out.println("ERROR_REASON=UNEXPECTED_SUCCESS");
            System.out.println("AUTHORIZATIONS=" + authorizations[0]);
            System.out.println("PROVIDER_INVOCATIONS=" + providerInvocations[0]);
        } catch (SigningJournalLockUnavailableException unavailable) {
            System.out.println("FAILURE_CLASS=" + unavailable.getClass().getName());
            System.out.println("ERROR_REASON=" + unavailable.reason());
            System.out.println("AUTHORIZATIONS=" + authorizations[0]);
            System.out.println("PROVIDER_INVOCATIONS=" + providerInvocations[0]);
            System.exit(EXPECTED_LOCK_REFUSAL_EXIT);
        }
        System.exit(1);
    }

    private record ExternalProcessKeyProvider(
            String keyIdentifier,
            Path encryptionKeyPath,
            Path requestBindingKeyPath) implements SigningResultJournalKeyProvider {
        @Override
        public SigningResultJournalKeys currentKeys() {
            return load(keyIdentifier);
        }

        @Override
        public SigningResultJournalKeys keysFor(String requestedKeyIdentifier) {
            return keyIdentifier.equals(requestedKeyIdentifier) ? load(requestedKeyIdentifier) : null;
        }

        private SigningResultJournalKeys load(String requestedKeyIdentifier) {
            try {
                return new SigningResultJournalKeys(
                        requestedKeyIdentifier,
                        Files.readAllBytes(encryptionKeyPath),
                        Files.readAllBytes(requestBindingKeyPath));
            } catch (IOException failure) {
                throw new IllegalStateException("External process journal keys are unavailable", failure);
            }
        }
    }
}
