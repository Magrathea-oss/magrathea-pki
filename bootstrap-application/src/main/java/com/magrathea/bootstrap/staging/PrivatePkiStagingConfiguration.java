package com.magrathea.bootstrap.staging;

import com.magrathea.trustengine.api.adapter.PrivatePkiStagingRoutes;
import com.magrathea.trustengine.infrastructure.kms.custody.encrypted.EncryptedSoftwareKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.x509.distribution.BouncyCastleCertificateChainEncoderAdapter;
import java.io.IOException;
import java.nio.file.Path;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.ServerResponse;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

@Configuration(proxyBeanMethods = false)
@Profile({"private-pki-staging", "private-pki-software"})
class PrivatePkiStagingConfiguration {
    @Bean(destroyMethod = "dispose")
    Scheduler stagingWorker() {
        return Schedulers.newBoundedElastic(4, 64, "private-pki-staging");
    }

    @Bean
    RouterFunction<ServerResponse> privatePkiStagingRoutes(Environment environment, Scheduler stagingWorker,
            ObjectProvider<EncryptedSoftwareKeyStoreAdapter> softwareCustody)
            throws IOException {
        var state = Path.of(environment.getRequiredProperty("magrathea.staging.state-directory"));
        var profiles = new StagingProfiles(Path.of(environment.getRequiredProperty("magrathea.staging.profile-directory")),
                environment.getProperty("magrathea.staging.profile-set", "ecdsa-p256"));
        var staging = new StagingRuntime(state, profiles, environment, stagingWorker, softwareCustody.getIfAvailable());
        return new PrivatePkiStagingRoutes(staging.initialize(), staging.existing(),
                new BouncyCastleCertificateChainEncoderAdapter()).router()
                .and(new PrivateCaConsoleRoutes(staging.consoleQueries()).router());
    }
}
