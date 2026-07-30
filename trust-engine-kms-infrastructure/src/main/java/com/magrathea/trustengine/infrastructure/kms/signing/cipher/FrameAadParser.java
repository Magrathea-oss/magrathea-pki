package com.magrathea.trustengine.infrastructure.kms.signing.cipher;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
public final class FrameAadParser {
	private FrameAadParser() {}
	public static JournalParsedAad parseAad(byte[] aad, int frameLength, long expectedSequence)
			throws IOException {
		try {
			ByteBuffer input = ByteBuffer.wrap(aad);
			if (input.getInt() != frameLength || input.getShort() != FrameConstants.FRAME_VERSION)
				throw new IOException("AAD frame length or version mismatch");
			short frameType = input.getShort();
			if ((frameType != FrameConstants.TERMINAL_RESULT_FRAME
					&& frameType != FrameConstants.RESERVATION_FRAME
					&& frameType != FrameConstants.PRIMARY_RESULT_SEGMENT
					&& frameType != FrameConstants.RECOVERY_RESULT_SEGMENT
					&& frameType != FrameConstants.PRIMARY_RESERVATION_SEGMENT
					&& frameType != FrameConstants.RECOVERY_RESERVATION_SEGMENT)
					|| input.getLong() != expectedSequence)
				throw new IOException("AAD frame type or sequence mismatch");
			String keyIdentifier = WireHelper.readBoundedUtf8(input,
					SigningResultJournalKeys.MAX_KEY_IDENTIFIER_BYTES);
			SigningOperationId operationId = new SigningOperationId(
					WireHelper.readBoundedUtf8(input, FrameConstants.MAX_OPERATION_ID_BYTES));
			byte[] requestBindingTag = WireHelper.readBounded(input,
					FrameConstants.REQUEST_BINDING_BYTES);
			if (requestBindingTag.length != FrameConstants.REQUEST_BINDING_BYTES)
				throw new IOException("AAD binding tag length mismatch");
			int nonceLength = Short.toUnsignedInt(input.getShort());
			int ciphertextLength = input.getInt();
			int maxPlaintext = WireStreamHelper.isReservationFrame(frameType)
					? FrameConstants.TIMED_RESERVATION_PLAINTEXT_BYTES
					: FrameConstants.MAX_TERMINAL_PLAINTEXT_BYTES;
			if (nonceLength != FrameConstants.GCM_NONCE_BYTES
					|| ciphertextLength < FrameConstants.GCM_TAG_BITS / Byte.SIZE
					|| ciphertextLength > maxPlaintext + FrameConstants.GCM_TAG_BITS / Byte.SIZE
					|| input.hasRemaining())
				throw new IOException("AAD nonce or ciphertext length mismatch");
			return new JournalParsedAad(frameType, keyIdentifier, operationId,
					requestBindingTag, nonceLength, ciphertextLength);
		} catch (BufferUnderflowException | IllegalArgumentException failure) {
			throw new IOException("Malformed AAD", failure);
		}
	}
}
