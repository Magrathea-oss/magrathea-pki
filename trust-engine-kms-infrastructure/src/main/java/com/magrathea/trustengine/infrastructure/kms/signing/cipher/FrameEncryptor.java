package com.magrathea.trustengine.infrastructure.kms.signing.cipher;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Encrypts a signing-result journal frame payload using AES-256-GCM.
 */
public final class FrameEncryptor {
	private FrameEncryptor() {}

	public static byte[] encryptFrame(long sequence, short frameType,
			SigningOperationId operationId, byte[] bindingTag, byte[] plaintext,
			byte[] nonce, SigningResultJournalKeys keys)
			throws GeneralSecurityException, IOException {
		byte[] keyId = WireHelper.boundedUtf8(keys.keyIdentifier(),
				SigningResultJournalKeys.MAX_KEY_IDENTIFIER_BYTES, "key identifier");
		byte[] opToken = WireHelper.boundedUtf8(operationId.token(),
				FrameConstants.MAX_OPERATION_ID_BYTES, "operation identity");
		int ctLen = plaintext.length + FrameConstants.GCM_TAG_BITS / Byte.SIZE;
		int aadLen = Integer.BYTES + Short.BYTES + Short.BYTES + Long.BYTES
				+ Short.BYTES + keyId.length + Short.BYTES + opToken.length
				+ Short.BYTES + bindingTag.length + Short.BYTES + Integer.BYTES;
		int frameLen = Integer.BYTES + aadLen + nonce.length + ctLen;
		if (Integer.BYTES + frameLen > FrameConstants.MAX_FRAME_BYTES)
			throw new IOException("Signing-result frame exceeds bound");
		ByteBuffer aadBuf = ByteBuffer.allocate(aadLen);
		aadBuf.putInt(frameLen).putShort(FrameConstants.FRAME_VERSION).putShort(frameType)
				.putLong(sequence);
		WireHelper.putBounded(aadBuf, keyId);
		WireHelper.putBounded(aadBuf, opToken);
		WireHelper.putBounded(aadBuf, bindingTag);
		aadBuf.putShort((short) nonce.length).putInt(ctLen);
		Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
		cipher.init(Cipher.ENCRYPT_MODE,
				new SecretKeySpec(keys.encryptionKey(), "AES"),
				new GCMParameterSpec(FrameConstants.GCM_TAG_BITS, nonce));
		cipher.updateAAD(aadBuf.array());
		byte[] ciphertext = cipher.doFinal(plaintext);
		ByteBuffer frame = ByteBuffer.allocate(Integer.BYTES + frameLen);
		frame.putInt(frameLen).putInt(aadLen).put(aadBuf.array()).put(nonce).put(ciphertext);
		return frame.array();
	}
}
