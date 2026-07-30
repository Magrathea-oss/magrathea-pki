package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.JournalCapacityManager;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
public final class JournalFrameIterator {
	private final JournalFrameDecoder dec;
	public JournalFrameIterator(JournalFrameDecoder dec) { this.dec = dec; }
	public JournalFrameResult iterate(ByteBuffer buf) throws IOException, GeneralSecurityException {
		List<CommittedResult> records = new ArrayList<>();
		Set<String> nonces = new HashSet<>();
		Set<SigningOperationId> opIds = new HashSet<>(), res = new HashSet<>(), terms = new HashSet<>();
		long seq = 1L;
		while (buf.hasRemaining()) {
			if (buf.remaining() < Integer.BYTES) throw new SigningJournalIntegrityException();
			int fl = buf.getInt();
			if (fl <= 0 || fl > JournalFrameDecoder.MAX_FRAME_BYTES_WITHOUT_LENGTH || buf.remaining() < fl)
				throw new SigningJournalIntegrityException();
			byte[] frame = new byte[Integer.BYTES + fl];
			ByteBuffer.wrap(frame).putInt(fl);
			buf.get(frame, Integer.BYTES, fl);
			CommittedResult rec = dec.decryptFrame(frame, seq++);
			if (rec.frameType() != FrameConstants.TERMINAL_RESULT_FRAME && rec.frameType() != FrameConstants.RESERVATION_FRAME)
				throw new SigningJournalIntegrityException();
			if (!nonces.add(HexFormat.of().formatHex(rec.nonce())))
				throw new SigningJournalIntegrityException();
			if (rec.reservation()) {
				if (!res.add(rec.operationId()) || terms.contains(rec.operationId()))
					throw new SigningJournalIntegrityException();
			} else if (!terms.add(rec.operationId())) throw new SigningJournalIntegrityException();
			opIds.add(rec.operationId()); records.add(rec);
			if (opIds.size() > JournalCapacityManager.MAX_RECORDS || records.size() > JournalCapacityManager.MAX_RECORDS * 2)
				throw new SigningJournalIntegrityException();
		}
		return new JournalFrameResult(List.copyOf(records), Set.copyOf(nonces), seq, res, terms);
	}
	public record JournalFrameResult(List<CommittedResult> records, Set<String> nonces, long nextSeq,
		Set<SigningOperationId> reservations, Set<SigningOperationId> terminals) {}
}
