package com.magrathea.trustengine.infrastructure.kms.signing.cipher;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class FrameDecryptor {
	private FrameDecryptor() {}
	public static JournalDecryptedFrame decryptFrame(byte[] frame, long expectedSequence,
			SigningResultJournalKeys keys) throws GeneralSecurityException, IOException {
		try {
			ByteBuffer input = ByteBuffer.wrap(frame);
			int frameLen = input.getInt();
			if (frameLen != input.remaining()) throw new IOException("Frame length mismatch");
			int aadLen = input.getInt();
			if (aadLen <= 0 || aadLen > frameLen - Integer.BYTES - FrameConstants.GCM_NONCE_BYTES - 16)
				throw new IOException("Invalid AAD length");
			byte[] aad = new byte[aadLen];
			input.get(aad);
			JournalParsedAad parsed = FrameAadParser.parseAad(aad, frameLen, expectedSequence);
			if (input.remaining() != parsed.nonceLength() + parsed.ciphertextLength())
				throw new IOException("Frame payload length mismatch");
			byte[] nonce = new byte[parsed.nonceLength()];
			input.get(nonce);
			byte[] ct = new byte[parsed.ciphertextLength()];
			input.get(ct);
			Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
			cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keys.encryptionKey(), "AES"),
					new GCMParameterSpec(FrameConstants.GCM_TAG_BITS, nonce));
			cipher.updateAAD(aad);
			try {
				return new JournalDecryptedFrame(parsed.frameType(), parsed.keyIdentifier(),
						parsed.operationId(), parsed.requestBindingTag(), nonce, cipher.doFinal(ct));
			} catch (AEADBadTagException auth) { throw new IOException("Frame authentication failure"); }
		} catch (BufferUnderflowException | IllegalArgumentException failure) {
			throw new IOException("Malformed frame", failure);
		}
	}
}
