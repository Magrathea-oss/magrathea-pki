package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningResultSegments;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.io.IOException;
import java.util.Objects;
/**
 * Decodes a committed segment slot into a {@link CommittedResult}.
 */
public final class JournalSegmentCommitter {
    private final JournalFrameDecoder decoder;
    public JournalSegmentCommitter(JournalFrameDecoder decoder) {
        this.decoder = decoder;
    }
    /**
     * Decodes a segment slot if committed, returning null if empty/torn.
     */
    public CommittedResult committedSegment(
            RestrictedSigningResultSegments.Slot slot,
            CommittedResult reservation,
            SigningResultJournalKeys keys,
            RestrictedSigningResultSegments.Role role)
            throws IOException, GeneralSecurityException {
        if (slot.status() != RestrictedSigningResultSegments.Status.COMMITTED) {
            return null;
        }
        CommittedResult terminal = decoder.decryptFrame(slot.frame(), reservation.sequence());
        byte[] assignedNonce = null; // will be verified via segments
        if (terminal.frameType() != role.identity()
                || !terminal.operationId().equals(reservation.operationId())
                || !terminal.keyIdentifier().equals(reservation.keyIdentifier())
                || !MessageDigest.isEqual(
                        terminal.requestBindingTag(), reservation.requestBindingTag())
                || !Objects.equals(
                        terminal.initialRequestTime(), reservation.initialRequestTime())) {
            throw new SigningJournalIntegrityException();
        }
        return new CommittedResult(
                terminal.sequence(), terminal.frameType(),
                terminal.operationId(), terminal.keyIdentifier(),
                terminal.requestBindingTag(), terminal.binding(),
                terminal.nonce(), terminal.result(), false,
                terminal.initialRequestTime(), terminal.completionTime(),
                slot.commitment(), terminal.intentCommitment());
    }
}
