package com.magrathea.trustengine.infrastructure.kms.signing.cipher;

import com.magrathea.trustengine.kms.signing.SigningFailureResult;
import com.magrathea.trustengine.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Encodes {@link SigningTerminalResult} into a bounded byte array.
 */
public final class ResultEncoder {
	private ResultEncoder() {}

	public static byte[] encode(SigningTerminalResult result) throws IOException {
		ByteArrayOutputStream encoded = new ByteArrayOutputStream();
		try (DataOutputStream output = new DataOutputStream(encoded)) {
			switch (result) {
				case SigningSuccessResult s -> {
					output.writeByte(FrameConstants.SUCCESS_RESULT);
					byte[] sig = s.derSignature();
					output.writeShort(sig.length);
					output.write(sig);
				}
				case SigningFailureResult f -> {
					output.writeByte(FrameConstants.FAILURE_RESULT);
					byte[] code = f.code().wireToken().getBytes(StandardCharsets.US_ASCII);
					output.writeShort(code.length);
					output.write(code);
				}
				case SigningUncertainResult ignored ->
					output.writeByte(FrameConstants.UNCERTAIN_RESULT);
			}
		}
		byte[] pt = encoded.toByteArray();
		if (pt.length > FrameConstants.MAX_RESULT_PLAINTEXT_BYTES)
			throw new IOException("Signing result exceeds plaintext bound");
		return pt;
	}
}
