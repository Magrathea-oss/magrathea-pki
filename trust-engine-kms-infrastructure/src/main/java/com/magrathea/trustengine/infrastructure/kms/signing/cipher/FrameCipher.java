package com.magrathea.trustengine.infrastructure.kms.signing.cipher;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Objects;
import java.util.Set;
public final class FrameCipher {
	private final FrameNonce nonce;
	public FrameCipher(SecureRandom secureRandom) { this.nonce = new FrameNonce(Objects.requireNonNull(secureRandom, "secureRandom")); }
	public byte[] encryptFrame(long seq, short ft, SigningOperationId opId, byte[] bt, byte[] pt, byte[] n, SigningResultJournalKeys keys) throws GeneralSecurityException, IOException {
		return FrameEncryptor.encryptFrame(seq, ft, opId, bt, pt, n, keys); }
	public JournalDecryptedFrame decryptFrame(byte[] frame, long es, SigningResultJournalKeys keys) throws GeneralSecurityException, IOException {
		return FrameDecryptor.decryptFrame(frame, es, keys); }
	public JournalParsedAad parseAad(byte[] aad, int fl, long es) throws IOException {
		return FrameAadParser.parseAad(aad, fl, es); }
	public byte[] requestBindingTag(SigningRequestBinding binding, byte[] key) throws GeneralSecurityException, IOException {
		return FrameBinding.requestBindingTag(binding, key); }
	public byte[] uniqueNonce(Set<String> existingNonces) { return nonce.uniqueNonce(existingNonces); }
	public int frameSize(String ki, SigningOperationId oid, int pt) throws IOException {
		return FrameSizeEstimator.frameSize(ki, oid, pt); }
	public byte[] encodeReservationPayload(Instant t) { return ReservationPayloadCodec.encode(t); }
	public Instant decodeReservationPayload(byte[] pt) throws IOException { return ReservationPayloadCodec.decode(pt); }
	public byte[] encodeTerminalPayload(SigningRequestBinding b, SigningTerminalResult r, String ic, Instant irt, Instant ct) throws IOException {
		return TerminalPayloadEncoder.encode(b, r, ic, irt, ct); }
	public JournalDecodedTerminal decodeTerminalPayload(SigningOperationId oid, byte[] pt) throws IOException { return TerminalPayloadDecoder.decode(oid, pt); }
	public String frameCommitment(byte[] domain, byte[] frame) { return FrameCommitment.frameCommitment(domain, frame); }
	public String fixedReservationCommitment(String ki, SigningOperationId oid, byte[] rbt, int tcb, Instant irt) throws IOException {
		return FrameCommitment.fixedReservationCommitment(ki, oid, rbt, tcb, irt); }
	public void requireCommitment(String commitment) throws IOException { FrameCommitment.requireCommitment(commitment); }
}
