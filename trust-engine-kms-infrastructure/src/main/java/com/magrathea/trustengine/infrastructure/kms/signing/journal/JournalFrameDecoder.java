package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameCipher;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.JournalDecodedTerminal;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.JournalParsedAad;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.ReservationPayloadCodec;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.TerminalPayloadDecoder;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
public final class JournalFrameDecoder {
	public static final int MAX_FRAME_BYTES_WITHOUT_LENGTH = FrameConstants.MAX_FRAME_BYTES - Integer.BYTES;
	private final FrameCipher cipher;
	private final JournalKeyResolver keyResolver;
	public JournalFrameDecoder(FrameCipher cipher, JournalKeyResolver keyResolver) {
		this.cipher = cipher; this.keyResolver = keyResolver;
	}
	public CommittedResult decryptFrame(byte[] frame, long es) throws GeneralSecurityException, IOException {
		try {
			ByteBuffer in = ByteBuffer.wrap(frame);
			int fl = in.getInt();
			if (fl != in.remaining()) throw new SigningJournalIntegrityException();
			int aadLen = in.getInt();
			if (aadLen <= 0 || aadLen > fl - Integer.BYTES - FrameConstants.GCM_NONCE_BYTES - 16)
				throw new SigningJournalIntegrityException();
			byte[] aad = new byte[aadLen]; in.get(aad);
			JournalParsedAad pa = cipher.parseAad(aad, fl, es);
			byte[] nonce = new byte[pa.nonceLength()]; in.get(nonce);
			byte[] ct = new byte[pa.ciphertextLength()]; in.get(ct);
			var keys = keyResolver.requireKeys(pa.keyIdentifier());
			var dec = cipher.decryptFrame(frame, es, keys);
			byte[] pt = dec.plaintext();
			boolean res = pa.frameType() != FrameConstants.TERMINAL_RESULT_FRAME;
			JournalDecodedTerminal term = res ? null : TerminalPayloadDecoder.decode(pa.operationId(), pt);
			if (term != null && !MessageDigest.isEqual(
					cipher.requestBindingTag(term.binding(), keys.requestBindingKey()), pa.requestBindingTag()))
				throw new SigningJournalIntegrityException();
			return new CommittedResult(es, pa.frameType(), pa.operationId(), pa.keyIdentifier(),
				pa.requestBindingTag(), term == null ? null : term.binding(), nonce,
				term == null ? null : term.result(), res, res ? ReservationPayloadCodec.decode(pt) : null,
				term == null ? null : term.completionTime(), cipher.frameCommitment(res
					? FrameConstants.RESERVATION_COMMITMENT_DOMAIN : FrameConstants.TERMINAL_COMMITMENT_DOMAIN, frame),
				term == null ? null : term.intentCommitment());
		} catch (BufferUnderflowException | IllegalArgumentException x) { throw new SigningJournalIntegrityException(); }
	}
}
