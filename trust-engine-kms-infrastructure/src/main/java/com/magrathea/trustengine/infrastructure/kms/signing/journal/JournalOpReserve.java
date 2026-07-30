package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import com.magrathea.trustengine.application.kms.signing.SigningJournalCapacityExhaustedException;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameCipher;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.SigningResultJournalFailure;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.JournalCapacityManager;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.application.kms.signing.SigningOperationIdConflictException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Objects;
public final class JournalOpReserve {
	private final JournalKeyResolver kr;
	private final JournalParser parser;
	private final JournalCapacityManager cm;
	private final FrameCipher cipher;
	private final JournalFileOps fileOps;
	public JournalOpReserve(JournalKeyResolver kr, JournalParser parser,
			JournalCapacityManager cm, FrameCipher cipher, JournalFileOps fileOps) {
		this.kr = kr; this.parser = parser; this.cm = cm; this.cipher = cipher; this.fileOps = fileOps;
	}
	public String appendReservation(SigningRequestBinding binding, Instant irt, FileChannel ch) throws Exception {
		ParsedJournal parsed = parser.parseComplete(ch);
		CommittedResult occ = parsed.records().stream()
			.filter(r -> r.operationId().equals(binding.operationId())).findFirst().orElse(null);
		if (occ != null) {
			var keys = kr.requireKeys(occ.keyIdentifier());
			byte[] tag = cipher.requestBindingTag(binding, keys.requestBindingKey());
			if (!MessageDigest.isEqual(tag, occ.requestBindingTag())) throw new SigningOperationIdConflictException();
			if (!occ.reservation()) throw new SigningResultJournalFailure("Terminal result exists");
			if (!Objects.equals(irt, occ.initialRequestTime())) throw new SigningJournalIntegrityException();
			return occ.frameCommitment();
		}
		if (JournalFileOps.operationCount(parsed) >= JournalOperations.MAX_RECORDS)
			throw new SigningJournalCapacityExhaustedException();
		var keys = kr.requireCurrentKeys();
		byte[] tag = cipher.requestBindingTag(binding, keys.requestBindingKey());
		String commitment = cipher.fixedReservationCommitment(keys.keyIdentifier(), binding.operationId(),
			tag, 128, irt);
		ch.position(ch.size());
		byte[] frame = cipher.encryptFrame(parsed.nextMainSequence(), FrameConstants.RESERVATION_FRAME,
			binding.operationId(), tag, cipher.encodeReservationPayload(irt),
			cipher.uniqueNonce(parsed.nonces()), keys);
		ByteBuffer buf = ByteBuffer.wrap(frame);
		while (buf.hasRemaining()) ch.write(buf);
		return commitment;
	}
}
