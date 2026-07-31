package com.magrathea.trustengine.infrastructure.kms.signing;
import com.magrathea.trustengine.application.kms.signing.*;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.SigningResultJournalFailure;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.JournalOperations;
import com.magrathea.trustengine.kms.signing.*;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
public final class RestrictedLocalSigningResultJournalAdapter implements SigningResultJournal {
	public static final String FILE_NAME = JournalOperations.FILE_NAME;
	public static final int MAX_FRAME_BYTES = 2048;
	public static final long MAX_JOURNAL_BYTES = JournalOperations.MAX_JOURNAL_BYTES;
	public static final int MAX_RECORDS = JournalOperations.MAX_RECORDS;
	public static final int SEGMENT_SLOT_BYTES = 64;
	public static final String PRIMARY_SEGMENT_SUFFIX = ".primary";
	public static final String RECOVERY_SEGMENT_SUFFIX = ".recovery";
	public static final String PRIMARY_RESERVATION_SUFFIX = ".reservation-primary";
	public static final String RECOVERY_RESERVATION_SUFFIX = ".reservation-recovery";
	private final JournalOperations ops;
	public RestrictedLocalSigningResultJournalAdapter(Path dir, SigningResultJournalKeyProvider kp) {
		this.ops = new JournalOperations(dir, kp, new java.security.SecureRandom(),
				new FileChannelSigningResultJournalDurability(), JournalOperations.MAX_JOURNAL_BYTES);
		try { this.ops.initialize(); } catch (IOException e) { throw new SigningResultJournalFailure("Cannot initialize", e); }
	}
	public RestrictedLocalSigningResultJournalAdapter(Path dir, SigningResultJournalKeyProvider kp, long maxBytes) {
		this.ops = new JournalOperations(dir, kp, new java.security.SecureRandom(),
				new FileChannelSigningResultJournalDurability(), maxBytes);
		try { this.ops.initialize(); } catch (IOException e) { throw new SigningResultJournalFailure("Cannot initialize", e); }
	}
	public RestrictedLocalSigningResultJournalAdapter(Path dir, SigningResultJournalKeyProvider kp, FileChannelSigningResultJournalDurability d) {
		this.ops = new JournalOperations(dir, kp, new java.security.SecureRandom(), d, JournalOperations.MAX_JOURNAL_BYTES);
		try { this.ops.initialize(); } catch (IOException e) { throw new SigningResultJournalFailure("Cannot initialize", e); }
	}
	public void reserve(SigningRequestBinding b) { ops.appendReservation(b, null); }
	public String reserveAudited(SigningRequestBinding b, Instant irt) { return ops.appendReservation(b, irt); }
	public void commit(SigningRequestBinding b, SigningTerminalResult r) { ops.appendTerminal(b, r, null, null, null); }
	public String commitAudited(SigningRequestBinding b, SigningTerminalResult r, String ic, Instant irt, Instant ct) { return ops.appendTerminal(b, r, ic, irt, ct); }
	public Optional<SigningJournalEvent.SigningSlotReserved> findCommittedReservation(SigningRequestBinding b) { return ops.findCommittedReservation(b); }
	public Optional<String> retainedKeyIdentifier(SigningOperationId oid) { return ops.retainedKeyIdentifier(oid); }
	public Optional<Instant> retainedInitialRequestTime(SigningOperationId oid) { return ops.retainedInitialRequestTime(oid); }
	public Optional<SigningJournalEvent.SigningCommitted> findCommittedOperation(SigningOperationId oid) { return ops.findCommittedOperation(oid); }
	public Optional<SigningJournalEvent.SigningCommitted> findCommittedAuditedOperation(SigningOperationId oid) { return ops.findCommittedAuditedOperation(oid); }
	public SigningTerminalResult committedResult(SigningRequestBinding b) { return ops.committedResult(b); }
	public Path journalPath() { return ops.journalPath(); }
	public long maximumJournalBytes() { return ops.maximumJournalBytes(); }
	public List<Path> logicalJournalPaths() throws IOException { return ops.logicalJournalPaths(); }
}
