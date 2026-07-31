package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import com.magrathea.trustengine.application.kms.signing.*;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameCipher;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.SigningResultJournalFailure;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningReservationSegments;
import com.magrathea.trustengine.kms.signing.*;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Optional;
public final class JournalOpQuery {
	private final JournalKeyResolver kr;
	private final JournalParser parser;
	private final JournalKeyScanner ks;
	private final RestrictedSigningReservationSegments rs;
	private final FrameCipher cipher;
	private final SigningResultJournalKeyProvider keyProvider;
	public JournalOpQuery(JournalKeyResolver kr, JournalParser parser, JournalKeyScanner ks,
			RestrictedSigningReservationSegments rs, FrameCipher cipher, SigningResultJournalKeyProvider kp) {
		this.kr = kr; this.parser = parser; this.ks = ks; this.rs = rs; this.cipher = cipher; this.keyProvider = kp;
	}
	public Optional<SigningJournalEvent.SigningSlotReserved> findCommittedReservation(SigningRequestBinding b, FileChannel ch) throws Exception {
		CommittedResult resv = parser.parseComplete(ch).records().stream().filter(c -> c.reservation() && c.operationId().equals(b.operationId())).findFirst().orElse(null);
		if (resv == null) return Optional.empty();
		var keys = kr.requireKeys(resv.keyIdentifier());
		if (!MessageDigest.isEqual(cipher.requestBindingTag(b, keys.requestBindingKey()), resv.requestBindingTag())) throw new SigningOperationIdConflictException();
		if (resv.initialRequestTime() == null) throw new SigningJournalIntegrityException();
		return Optional.of(new SigningJournalEvent.SigningSlotReserved(b, resv.initialRequestTime(), resv.frameCommitment()));
	}
	public Optional<String> retainedKeyIdentifier(SigningOperationId oid, FileChannel ch) throws IOException { return Optional.ofNullable(ks.scanRetainedKeyIdentifiers(ch).get(oid)); }
	public Optional<Instant> retainedInitialRequestTime(SigningOperationId oid, FileChannel ch) throws Exception {
		parser.parseComplete(ch);
		return Optional.ofNullable(rs.retainedInitialRequestTimes(keyProvider).get(oid));
	}
	public Optional<SigningJournalEvent.SigningCommitted> findCommittedOperation(SigningOperationId oid, FileChannel ch) throws Exception {
		ParsedJournal parsed = parser.parseComplete(ch);
		CommittedResult term = parsed.records().stream().filter(c -> !c.reservation() && c.operationId().equals(oid)).findFirst().orElse(null);
		if (term == null) return Optional.empty();
		CommittedResult resv = parsed.records().stream().filter(c -> c.reservation() && c.operationId().equals(oid)).findFirst().orElse(null);
		String reservationCommitment = resv != null ? resv.frameCommitment() : term.frameCommitment();
		String intentCommitment = term.intentCommitment() != null ? term.intentCommitment() : term.frameCommitment();
		Instant irt = term.initialRequestTime() != null ? term.initialRequestTime() : (resv != null && resv.initialRequestTime() != null ? resv.initialRequestTime() : java.time.Instant.EPOCH);
		Instant ct = term.completionTime() != null ? term.completionTime() : java.time.Instant.EPOCH;
		return Optional.of(new SigningJournalEvent.SigningCommitted(
				term.binding(), term.result(), irt, ct, reservationCommitment, intentCommitment, term.frameCommitment()));
	}
	public Optional<SigningJournalEvent.SigningCommitted> findCommittedAuditedOperation(SigningOperationId oid, FileChannel ch) throws Exception {
		ParsedJournal parsed = parser.parseComplete(ch);
		CommittedResult term = parsed.records().stream().filter(c -> !c.reservation() && c.operationId().equals(oid) && c.intentCommitment() != null).findFirst().orElse(null);
		if (term == null) return Optional.empty();
		CommittedResult resv = parsed.records().stream().filter(c -> c.reservation() && c.operationId().equals(oid)).findFirst().orElseThrow(SigningJournalIntegrityException::new);
		if (resv.initialRequestTime() == null || term.initialRequestTime() == null || term.completionTime() == null || !resv.initialRequestTime().equals(term.initialRequestTime())) throw new SigningJournalIntegrityException();
		return Optional.of(new SigningJournalEvent.SigningCommitted(
				term.binding(), term.result(), term.initialRequestTime(), term.completionTime(), resv.frameCommitment(), term.intentCommitment(), term.frameCommitment()));
	}
	public SigningTerminalResult committedResult(SigningRequestBinding b, FileChannel ch) throws Exception {
		CommittedResult rec = parser.parseComplete(ch).records().stream().filter(c -> !c.reservation() && c.operationId().equals(b.operationId())).findFirst().orElseThrow(() -> new SigningResultJournalFailure("No committed terminal result exists"));
		var keys = kr.requireKeys(rec.keyIdentifier());
		if (!MessageDigest.isEqual(cipher.requestBindingTag(b, keys.requestBindingKey()), rec.requestBindingTag())) throw new SigningJournalIntegrityException();
		return rec.result();
	}
}
