package com.magrathea.trustengine.infrastructure.kms.signing.cipher;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Wire-format helpers for bounded-length fields in journal frames.
 */
public final class WireHelper {
	private WireHelper() {}

	public static byte[] boundedUtf8(String value, int maximum, String role) throws IOException {
		byte[] encoded = Objects.requireNonNull(value, role).getBytes(StandardCharsets.UTF_8);
		if (encoded.length == 0 || encoded.length > maximum)
			throw new IOException("Signing-result " + role + " exceeds bound");
		return encoded;
	}

	public static String readBoundedUtf8(ByteBuffer input, int maximum) throws IOException {
		return new String(readBounded(input, maximum), StandardCharsets.UTF_8);
	}

	public static byte[] readBounded(ByteBuffer input, int maximum) throws IOException {
		int length = Short.toUnsignedInt(input.getShort());
		if (length > maximum || input.remaining() < length)
			throw new IOException("Bounded field length exceeds maximum");
		byte[] value = new byte[length];
		input.get(value);
		return value;
	}

	public static void putBounded(ByteBuffer output, byte[] value) {
		output.putShort((short) value.length).put(value);
	}
}
