package com.magrathea.trustengine.infrastructure.kms.signing.cipher;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;

public final class TerminalPayloadEncoder {
	private TerminalPayloadEncoder() {}
	public static byte[] encode(SigningRequestBinding b, SigningTerminalResult r,
			String ic, Instant irt, Instant ct) throws IOException {
		ByteArrayOutputStream enc = new ByteArrayOutputStream();
		try (DataOutputStream out = new DataOutputStream(enc)) {
			out.writeByte(ic == null ? FrameConstants.LEGACY_TERMINAL_PAYLOAD_VERSION
					: FrameConstants.TIMED_LINKED_TERMINAL_PAYLOAD_VERSION);
			if (ic != null) {
				WireStreamHelper.writeBounded(out, ic.getBytes(StandardCharsets.US_ASCII),
						FrameConstants.COMMITMENT_BYTES);
				WireStreamHelper.writeBounded(out, InstantCodec.encodedInstant(irt),
						Long.BYTES + Integer.BYTES);
				WireStreamHelper.writeBounded(out, InstantCodec.encodedInstant(ct),
						Long.BYTES + Integer.BYTES);
			}
			WireStreamHelper.writeBounded(out, b.callerIdentity().getBytes(StandardCharsets.UTF_8),
					FrameConstants.MAX_CALLER_IDENTITY_BYTES);
			WireStreamHelper.writeBounded(out, b.keyHandle().token().getBytes(StandardCharsets.UTF_8),
					FrameConstants.MAX_KEY_HANDLE_BYTES);
			WireStreamHelper.writeBounded(out, b.operationKind().wireToken()
					.getBytes(StandardCharsets.US_ASCII), FrameConstants.MAX_OPERATION_KIND_BYTES);
			WireStreamHelper.writeBounded(out, b.signingScheme().wireToken()
					.getBytes(StandardCharsets.US_ASCII), FrameConstants.MAX_SIGNING_SCHEME_BYTES);
			WireStreamHelper.writeBounded(out, b.fingerprint().bytes(),
					FrameConstants.REQUEST_FINGERPRINT_BYTES);
			WireStreamHelper.writeBounded(out, ResultCodec.encode(r),
					FrameConstants.MAX_RESULT_PLAINTEXT_BYTES);
		}
		byte[] pt = enc.toByteArray();
		if (pt.length > FrameConstants.MAX_TERMINAL_PLAINTEXT_BYTES)
			throw new IOException("Signing terminal payload exceeds plaintext bound");
		return pt;
	}
}
