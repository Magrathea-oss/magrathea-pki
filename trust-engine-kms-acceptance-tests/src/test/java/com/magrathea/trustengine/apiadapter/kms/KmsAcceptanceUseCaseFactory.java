package com.magrathea.trustengine.apiadapter.kms;

import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.AuditedSigningAuthorizationPort;
import com.magrathea.trustengine.application.kms.signing.AuditedSigningCheckpointPort;
import com.magrathea.trustengine.application.kms.signing.AuditedSigningProtocolLock;
import com.magrathea.trustengine.application.kms.signing.ContentSigningProviderPort;
import com.magrathea.trustengine.application.kms.signing.RecoverAuditedSigningUseCase;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.audit.SigningAuditPort;
import com.magrathea.trustengine.application.kms.signing.SigningRequestFingerprintPort;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournal;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaSigningRequestFingerprintAdapter;
import java.time.Clock;

/** Test composition root wiring the real infrastructure fingerprint adapter. */
public final class KmsAcceptanceUseCaseFactory {
    private KmsAcceptanceUseCaseFactory() { }

    public static AuditedSignContentUseCase auditedSigning(
            AuditedSigningAuthorizationPort authorization,
            RecoverableKeyCustodyPort custody,
            SigningResultJournalKeyProvider keyProvider,
            SigningResultJournal journal,
            SigningAuditPort audit,
            ContentSigningProviderPort signingProvider,
            AuditedSigningProtocolLock protocolLock,
            Clock clock) {
        return auditedSigning(authorization, custody, keyProvider, journal, audit,
                signingProvider, protocolLock, clock, AuditedSigningCheckpointPort.NONE);
    }

    public static AuditedSignContentUseCase auditedSigning(
            AuditedSigningAuthorizationPort authorization,
            RecoverableKeyCustodyPort custody,
            SigningResultJournalKeyProvider keyProvider,
            SigningResultJournal journal,
            SigningAuditPort audit,
            ContentSigningProviderPort signingProvider,
            AuditedSigningProtocolLock protocolLock,
            Clock clock,
            AuditedSigningCheckpointPort checkpointPort) {
        return new AuditedSignContentUseCase(authorization, custody, keyProvider, journal,
                audit, signingProvider, protocolLock, clock, checkpointPort, fingerprintPort());
    }

    public static RecoverAuditedSigningUseCase recovery(
            AuditedSigningAuthorizationPort authorization,
            RecoverableKeyCustodyPort custody,
            SigningResultJournalKeyProvider keyProvider,
            SigningResultJournal journal,
            SigningAuditPort audit,
            AuditedSigningProtocolLock protocolLock,
            Clock clock) {
        return new RecoverAuditedSigningUseCase(authorization, custody, keyProvider,
                journal, audit, protocolLock, clock, fingerprintPort());
    }

    private static SigningRequestFingerprintPort fingerprintPort() {
        return new JcaSigningRequestFingerprintAdapter();
    }
}
