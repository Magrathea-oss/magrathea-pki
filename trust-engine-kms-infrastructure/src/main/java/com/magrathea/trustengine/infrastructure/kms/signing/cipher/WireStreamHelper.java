package com.magrathea.trustengine.infrastructure.kms.signing.cipher;

import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.MessageDigest;

/**
 * Wire-format helpers for stream-based encoding and canonical hashing.
 */
public final class WireStreamHelper {
	private WireStreamHelper() {}

	public static void writeBounded(DataOutputStream output, byte[] value, int maximum)
			throws IOException {
		if (value.length > maximum || value.length > Short.MAX_VALUE)
			throw new IOException("Signing terminal field exceeds bound");
		output.writeShort(value.length);
		output.write(value);
	}

	public static void writeCanonical(DataOutputStream output, byte[] value) throws IOException {
		output.writeInt(value.length);
		output.write(value);
	}

	public static void updateCanonical(MessageDigest digest, byte[] value) {
		digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(value.length).array());
		digest.update(value);
	}

	public static boolean isReservationFrame(short frameType) {
		return frameType == FrameConstants.RESERVATION_FRAME
				|| frameType == FrameConstants.PRIMARY_RESERVATION_SEGMENT
				|| frameType == FrameConstants.RECOVERY_RESERVATION_SEGMENT;
	}
}
