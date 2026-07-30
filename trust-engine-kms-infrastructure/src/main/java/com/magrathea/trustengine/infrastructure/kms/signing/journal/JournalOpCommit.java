package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameCipher;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.SigningResultJournalFailure;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.security.MessageDigest;
import java.time.Instant;
public final class JournalOpCommit {
	private final JournalKeyResolver kr;
	private final JournalParser parser;
	private final FrameCipher cipher;
	private final FileChannelSigningResultJournalDurability durability;
	public JournalOpCommit(JournalKeyResolver kr, JournalParser parser, FrameCipher cipher,
			FileChannelSigningResultJournalDurability durability) {
		this.kr = kr; this.parser = parser; this.cipher = cipher; this.durability = durability;
	}
	public String appendTerminal(SigningRequestBinding b, SigningTerminalResult r, String ic, Instant irt, Instant ct, FileChannel ch) throws Exception {
		ParsedJournal parsed = parser.parseComplete(ch);
		if (parsed.records().stream().anyMatch(x -> !x.reservation() && x.operationId().equals(b.operationId())))
			throw new SigningResultJournalFailure("Terminal result exists");
		CommittedResult resv = parsed.records().stream().filter(x -> x.reservation() && x.operationId().equals(b.operationId())).findFirst().orElse(null);
		if (ic != null && (resv == null || !irt.equals(resv.initialRequestTime()))) throw new SigningJournalIntegrityException();
		if (resv == null && JournalFileOps.operationCount(parsed) >= JournalOperations.MAX_RECORDS)
			throw new com.magrathea.trustengine.application.kms.signing.SigningJournalCapacityExhaustedException();
		var keys = resv == null ? kr.requireCurrentKeys() : kr.requireKeys(resv.keyIdentifier());
		byte[] tag = cipher.requestBindingTag(b, keys.requestBindingKey());
		if (resv != null && !MessageDigest.isEqual(tag, resv.requestBindingTag())) throw new SigningJournalIntegrityException();
		byte[] frame = cipher.encryptFrame(parsed.nextMainSequence(), FrameConstants.TERMINAL_RESULT_FRAME, b.operationId(), tag,
			cipher.encodeTerminalPayload(b, r, ic, irt, ct), cipher.uniqueNonce(parsed.nonces()), keys);
		if (frame.length > FrameConstants.MAX_FRAME_BYTES)
			throw new com.magrathea.trustengine.application.kms.signing.SigningJournalCapacityExhaustedException();
		ch.position(ch.size());
		ByteBuffer buf = ByteBuffer.wrap(frame); while (buf.hasRemaining()) ch.write(buf);
		durability.forceTerminalCommit(ch);
		return cipher.frameCommitment(FrameConstants.TERMINAL_COMMITMENT_DOMAIN, frame);
	}
}
