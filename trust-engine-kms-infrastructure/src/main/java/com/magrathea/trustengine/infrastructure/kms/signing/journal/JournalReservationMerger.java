package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import java.util.Set;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningReservationSegments;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningReservationSegments.Allocation;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningReservationSegments.Pair;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningReservationSegments.Slot;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningReservationSegments.Status;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningReservationSegments.StoredAllocation;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
public final class JournalReservationMerger {
	private final JournalKeyResolver kr;
	private final JournalFrameDecoder dec;
	private final RestrictedSigningReservationSegments rs;
	public JournalReservationMerger(JournalKeyResolver kr, JournalFrameDecoder dec, RestrictedSigningReservationSegments rs) {
		this.kr = kr; this.dec = dec; this.rs = rs;
	}
	public List<CommittedResult> mergeReservations(ParsedJournal main, SigningResultJournalKeyProvider kp, boolean rd, Set<com.magrathea.trustengine.kms.signing.SigningOperationId> res)
			throws IOException, GeneralSecurityException {
		List<CommittedResult> records = new ArrayList<>(main.records());
		for (StoredAllocation stored : rs.readAll(kp, rd)) {
			Allocation alloc = stored.allocation();
			var keys = kr.requireKeys(alloc.keyIdentifier());
			Pair pair = stored.pair();
			if ((pair.primary().status() == Status.EMPTY && pair.recovery().status() != Status.EMPTY)
					|| (pair.primary().status() == Status.COMMITTED && pair.recovery().status() != Status.EMPTY)
					|| pair.recovery().status() == Status.TORN)
				throw new SigningJournalIntegrityException();
			Slot cs = pair.primary().status() == Status.COMMITTED ? pair.primary()
					: pair.recovery().status() == Status.COMMITTED ? pair.recovery() : null;
			if (cs == null) continue;
			CommittedResult d = dec.decryptFrame(cs.frame(), 0L);
			short et = cs == pair.primary() ? FrameConstants.PRIMARY_RESERVATION_SEGMENT : FrameConstants.RECOVERY_RESERVATION_SEGMENT;
			if (d.frameType() != et || !d.reservation() || !d.operationId().equals(alloc.operationId())
					|| !d.keyIdentifier().equals(alloc.keyIdentifier())
					|| !MessageDigest.isEqual(d.requestBindingTag(), alloc.requestBindingTag())
					|| !res.add(d.operationId()))
				throw new SigningJournalIntegrityException();
			records.add(new CommittedResult(0L, d.frameType(), d.operationId(), d.keyIdentifier(),
					d.requestBindingTag(), null, d.nonce(), null, true, d.initialRequestTime(), null,
					alloc.reservationCommitment(), null));
		}
		return records;
	}
}
