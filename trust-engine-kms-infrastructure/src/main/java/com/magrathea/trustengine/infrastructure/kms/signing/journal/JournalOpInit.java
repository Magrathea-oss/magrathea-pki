package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultReplayUnavailableException;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameCipher;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.SigningResultJournalFailure;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.JournalCapacityManager;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.JournalIntegrityVerifier;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningReservationSegments;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningResultSegments;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Objects;
public final class JournalOpInit {
	public final Path directory, journal;
	public final SigningResultJournalKeyProvider keyProvider;
	public final SecureRandom secureRandom;
	public final FileChannelSigningResultJournalDurability durability;
	public JournalCapacityManager cm; public JournalIntegrityVerifier iv; public FrameCipher cipher;
	public JournalKeyResolver kr; public JournalFileOps fileOps; public JournalKeyScanner ks;
	public JournalFrameDecoder dec; public JournalFrameIterator fit; public JournalParser parser;
	public JournalReservationMerger rm; public JournalResultMerger resultM; public JournalSegmentCommitter sc;
	public RestrictedSigningResultSegments seg; public RestrictedSigningReservationSegments rs;
	public JournalOpInit(Path dir, SigningResultJournalKeyProvider kp, SecureRandom sr,
			FileChannelSigningResultJournalDurability dur, long maxBytes) {
		this.directory = Objects.requireNonNull(dir).toAbsolutePath().normalize();
		this.journal = this.directory.resolve("signing-result-journal-v1.bin");
		this.keyProvider = kp; this.secureRandom = sr; this.durability = dur;
		this.cm = new JournalCapacityManager(maxBytes);
		this.iv = new JournalIntegrityVerifier(this.directory, this.journal, resolveOwner());
		this.cipher = new FrameCipher(sr); this.kr = new JournalKeyResolver(kp);
		this.fileOps = new JournalFileOps(this.iv);
		this.rs = new RestrictedSigningReservationSegments(this.directory, dur, resolveOwner());
		this.seg = new RestrictedSigningResultSegments(this.directory, dur, resolveOwner());
		this.ks = new JournalKeyScanner(this.iv, this.cm, this.rs);
		this.dec = new JournalFrameDecoder(this.cipher, this.kr); this.fit = new JournalFrameIterator(this.dec);
		this.parser = new JournalParser(this.iv, this.cm, this.fit);
		this.rm = new JournalReservationMerger(this.kr, this.dec, this.rs); this.sc = new JournalSegmentCommitter(this.dec);
		this.resultM = new JournalResultMerger(this.kr, this.sc, this.seg);
	}
	private java.nio.file.attribute.UserPrincipal resolveOwner() {
		try { return iv.resolveProcessOwner(); } catch (IOException e) { throw new SigningResultJournalFailure("Cannot resolve owner", e); }
	}
	public void initialize() throws IOException {
		iv.ensureRestrictedDirectory(durability); iv.ensureDurableJournal(durability);
		try (FileChannel ch = fileOps.openJournal(StandardOpenOption.READ, StandardOpenOption.WRITE); var ignored = ch.lock()) {
			try { parser.parseComplete(ch); } catch (SigningResultReplayUnavailableException e) { ks.scanRetainedKeyIdentifiers(ch); }
		} catch (SigningJournalIntegrityException e) { throw e; }
		catch (IOException | GeneralSecurityException e) { throw new SigningResultJournalFailure("Cannot initialize", e); }
	}
}
