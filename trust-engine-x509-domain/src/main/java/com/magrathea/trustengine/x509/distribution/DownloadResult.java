package com.magrathea.trustengine.x509.distribution;

public sealed interface DownloadResult {
    record Success(byte[] data) implements DownloadResult {}
    record Failure(DistributionError error) implements DownloadResult {}
}
