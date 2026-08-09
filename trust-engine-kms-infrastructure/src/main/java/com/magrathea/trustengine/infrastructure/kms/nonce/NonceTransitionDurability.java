package com.magrathea.trustengine.infrastructure.kms.nonce;

import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Set;

/** Fault-injectable nonce-authority write, native transition, and directory-force boundary. */
public interface NonceTransitionDurability {
    void writeAndForce(Path path, byte[] bytes, Set<PosixFilePermission> permissions)
            throws IOException;

    void renameNoReplace(Path observedSource, Path absentTarget) throws IOException;

    void forceDirectory(Path directory) throws IOException;

    /** Exact selected Java/native transition-boundary identity for external attestation binding. */
    String boundaryIdentity();

    /** True only for a boundary that invokes Linux renameat2 with RENAME_NOREPLACE. */
    boolean providesRenameat2NoReplace();
}
