package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import com.magrathea.trustengine.application.kms.signing.*;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.SigningResultJournalFailure;
import com.magrathea.trustengine.kms.signing.*;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock; import java.util.function.Function;
import java.util.function.Function;
@FunctionalInterface interface ThrowingFunction<T,R> { R apply(T t) throws Exception; }
public final class JournalOperations {
	public static final String FILE_NAME = "signing-result-journal-v1.bin";
	public static final long MAX_JOURNAL_BYTES = 16L * 1024L * 1024L;
	public static final int MAX_RECORDS = 10_000;
	private static final ConcurrentHashMap<Path, ReentrantLock> LOCKS = new ConcurrentHashMap<>();
	private final JournalOpInit init; private final JournalOpReserve reserve;
	private final JournalOpCommit commit; private final JournalOpQuery query;
	private final JournalOpMisc misc; private final Path journal;
	public JournalOperations(Path dir, SigningResultJournalKeyProvider kp, SecureRandom sr,
			FileChannelSigningResultJournalDurability dur, long maxBytes) {
		this.init = new JournalOpInit(dir, kp, sr, dur, maxBytes);
		this.journal = init.journal;
		this.reserve = new JournalOpReserve(init.kr, init.parser, init.cm, init.cipher, init.fileOps);
		this.commit = new JournalOpCommit(init.kr, init.parser, init.cipher, dur);
		this.query = new JournalOpQuery(init.kr, init.parser, init.ks, init.rs, init.cipher, kp);
		this.misc = new JournalOpMisc(init.cm, init.seg);
	}
	public void initialize() throws IOException { init.initialize(); }
	private <T> T withLock(ThrowingFunction<FileChannel, T> fn) {
		var l = LOCKS.computeIfAbsent(journal, k -> new ReentrantLock()); l.lock();
		try (var ch = init.fileOps.openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE); var ig = ch.lock()) { return fn.apply(ch); }
		catch (SigningJournalIntegrityException | SigningJournalCapacityExhaustedException | SigningOperationIdConflictException | SigningResultJournalFailure e) { throw e; }
		catch (Exception e) { throw new SigningResultJournalFailure("Op failed", e); }
		finally { l.unlock(); }
	}
	public String appendReservation(SigningRequestBinding b, Instant irt) { return withLock(ch -> reserve.appendReservation(b, irt, ch)); }
	public String appendTerminal(SigningRequestBinding b, SigningTerminalResult r, String ic, Instant irt, Instant ct) { return withLock(ch -> commit.appendTerminal(b, r, ic, irt, ct, ch)); }
	public Optional<SigningJournalEvent.SigningSlotReserved> findCommittedReservation(SigningRequestBinding b) { return withLock(ch -> query.findCommittedReservation(b, ch)); }
	public Optional<String> retainedKeyIdentifier(SigningOperationId oid) { return withLock(ch -> query.retainedKeyIdentifier(oid, ch)); }
	public Optional<Instant> retainedInitialRequestTime(SigningOperationId oid) { return withLock(ch -> query.retainedInitialRequestTime(oid, ch)); }
	public Optional<SigningJournalEvent.SigningCommitted> findCommittedOperation(SigningOperationId oid) { return withLock(ch -> query.findCommittedOperation(oid, ch)); }
	public Optional<SigningJournalEvent.SigningCommitted> findCommittedAuditedOperation(SigningOperationId oid) { return withLock(ch -> query.findCommittedAuditedOperation(oid, ch)); }
	public SigningTerminalResult committedResult(SigningRequestBinding b) { return withLock(ch -> query.committedResult(b, ch)); }
	public Path journalPath() { return misc.journalPath(journal); }
	public long maximumJournalBytes() { return misc.maximumJournalBytes(); }
	public List<Path> logicalJournalPaths() throws IOException { return misc.logicalJournalPaths(); }
}
