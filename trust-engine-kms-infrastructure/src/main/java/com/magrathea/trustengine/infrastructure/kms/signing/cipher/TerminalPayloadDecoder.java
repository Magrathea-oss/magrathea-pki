package com.magrathea.trustengine.infrastructure.kms.signing.cipher;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
public final class TerminalPayloadDecoder {
	private TerminalPayloadDecoder() {}
	public static JournalDecodedTerminal decode(SigningOperationId oid, byte[] pt) throws IOException {
		try {
			ByteBuffer in = ByteBuffer.wrap(pt);
			byte ver = in.get();
			if (ver != FrameConstants.LEGACY_TERMINAL_PAYLOAD_VERSION && ver != FrameConstants.LINKED_TERMINAL_PAYLOAD_VERSION && ver != FrameConstants.TIMED_LINKED_TERMINAL_PAYLOAD_VERSION)
				throw new IOException("Unsupported terminal payload version");
			boolean linked = ver == FrameConstants.LINKED_TERMINAL_PAYLOAD_VERSION || ver == FrameConstants.TIMED_LINKED_TERMINAL_PAYLOAD_VERSION;
			String ic = linked ? new String(WireHelper.readBounded(in, FrameConstants.COMMITMENT_BYTES), StandardCharsets.US_ASCII) : null;
			if (ic != null) FrameCommitment.requireCommitment(ic);
			Instant irt = ver == FrameConstants.TIMED_LINKED_TERMINAL_PAYLOAD_VERSION ? InstantCodec.readInstant(in) : null;
			Instant ct = ver == FrameConstants.TIMED_LINKED_TERMINAL_PAYLOAD_VERSION ? InstantCodec.readInstant(in) : null;
			String callerId = new String(WireHelper.readBounded(in, FrameConstants.MAX_CALLER_IDENTITY_BYTES), StandardCharsets.UTF_8);
			KeyHandle kh = new KeyHandle(new String(WireHelper.readBounded(in, FrameConstants.MAX_KEY_HANDLE_BYTES), StandardCharsets.UTF_8));
			SigningOperationKind ok = SigningOperationKind.findByWireToken(new String(WireHelper.readBounded(in, FrameConstants.MAX_OPERATION_KIND_BYTES), StandardCharsets.US_ASCII)).orElseThrow(() -> new IOException("Unknown operation kind"));
			SigningScheme ss = SigningScheme.findByWireToken(new String(WireHelper.readBounded(in, FrameConstants.MAX_SIGNING_SCHEME_BYTES), StandardCharsets.US_ASCII)).orElseThrow(() -> new IOException("Unknown signing scheme"));
			SigningRequestFingerprint fp = new SigningRequestFingerprint(WireHelper.readBounded(in, FrameConstants.REQUEST_FINGERPRINT_BYTES));
			SigningTerminalResult result = ResultCodec.decode(WireHelper.readBounded(in, FrameConstants.MAX_RESULT_PLAINTEXT_BYTES));
			if (in.hasRemaining()) throw new IOException("Terminal payload has trailing data");
			return new JournalDecodedTerminal(new SigningRequestBinding(oid, callerId, kh, ok, ss, fp), result, ic, irt, ct);
		} catch (BufferUnderflowException | IllegalArgumentException failure) {
			throw new IOException("Malformed terminal payload", failure);
		}
	}
}
