package com.magrathea.trustengine.infrastructure.kms.signing;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
public final class JournalOpMisc {
	private final JournalCapacityManager cm;
	private final RestrictedSigningResultSegments seg;
	public JournalOpMisc(JournalCapacityManager cm, RestrictedSigningResultSegments seg) {
		this.cm = cm; this.seg = seg;
	}
	public Path journalPath(Path journal) { return journal; }
	public long maximumJournalBytes() { return cm.maximumJournalBytes(); }
	public List<Path> logicalJournalPaths() throws IOException { return seg.paths(); }
}
