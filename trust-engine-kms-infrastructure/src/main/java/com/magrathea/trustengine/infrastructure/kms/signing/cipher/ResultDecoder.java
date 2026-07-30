package com.magrathea.trustengine.infrastructure.kms.signing.cipher;

import com.magrathea.trustengine.kms.signing.SigningFailureCode;
import com.magrathea.trustengine.kms.signing.SigningFailureResult;
import com.magrathea.trustengine.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/**
 * Decodes a {@link SigningTerminalResult} from a bounded byte array.
 */
public final class ResultDecoder {
	private ResultDecoder() {}

	public static SigningTerminalResult decode(byte[] plaintext) throws IOException {
		try {
			ByteBuffer input = ByteBuffer.wrap(plaintext);
			return switch (Byte.toUnsignedInt(input.get())) {
				case FrameConstants.SUCCESS_RESULT ->
					new SigningSuccessResult(WireHelper.readBounded(input, 72));
				case FrameConstants.FAILURE_RESULT -> {
					String token = new String(WireHelper.readBounded(input, 64),
							StandardCharsets.US_ASCII);
					yield new SigningFailureResult(SigningFailureCode.findByWireToken(token)
							.orElseThrow(() -> new IOException("Unknown failure code")));
				}
				case FrameConstants.UNCERTAIN_RESULT -> new SigningUncertainResult();
				default -> throw new IOException("Unknown result type");
			};
		} catch (BufferUnderflowException | IllegalArgumentException failure) {
			throw new IOException("Malformed result payload", failure);
		}
	}
}
