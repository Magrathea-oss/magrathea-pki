package com.magrathea.trustengine.apiadapter.x509.staging;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

public final class StagingImageSteps {
    private static final Duration BUILD_TIMEOUT = Duration.ofMinutes(3);
    private final String runId = UUID.randomUUID().toString();
    private final String container = "magrathea-pki-image-test-" + runId;
    private final String imagePrefix = "localhost/magrathea-pki:acceptance-" + runId;
    private final Path project = Path.of("..").toAbsolutePath().normalize();
    private Path work;
    private Path cache;

    @Given("the staging source snapshot and its pinned build inputs are available")
    public void inputs() throws Exception {
        cache = Path.of(System.getProperty("pki.staging.mavenRepository",
                Path.of(System.getProperty("user.home"), ".m2", "repository").toString())).toAbsolutePath();
        work = Files.createTempDirectory("pki-staging-image-");
        assertTrue(Files.isDirectory(cache), "An offline Maven repository is required");
    }

    @When("the release image is built in two independent clean build directories")
    public void build() throws Exception {
        for (String attempt : new String[] {"first", "second"}) {
            checked(BUILD_TIMEOUT, "build-" + attempt, project.resolve("scripts/build-private-pki-staging").toString(),
                    project.toString(), work.resolve(attempt).toString(), cache.toString(), imagePrefix + "-" + attempt);
        }
    }

    @Then("the resulting image manifests identify identical images")
    public void sameImage() throws Exception {
        assertEquals(Files.readString(work.resolve("first/source.sha256")),
                Files.readString(work.resolve("second/source.sha256")));
        assertEquals(Files.readString(work.resolve("first/image.id")),
                Files.readString(work.resolve("second/image.id")));
        String digest = Files.readString(work.resolve("first/image.digest")).strip();
        assertTrue(digest.matches("sha256:[0-9a-f]{64}"), digest);
        assertEquals(digest, Files.readString(work.resolve("second/image.digest")).strip());
    }

    @Then("the image runs the private PKI server as an unprivileged user")
    public void runsUnprivileged() throws Exception {
        checked(Duration.ofSeconds(30), "container-start", "podman", "run", "--rm", "-d",
                "--network=none", "--name", container, imagePrefix + "-first", "--server.port=0");
        var deadline = Instant.now().plusSeconds(25);
        String logs;
        do {
            logs = checked(Duration.ofSeconds(5), "container-log", "podman", "logs", container);
            if (logs.contains("Started MagratheaPKIApplication")) {
                assertEquals("10001", checked(Duration.ofSeconds(5), "container-user",
                        "podman", "exec", container, "id", "-u").strip());
                return;
            }
            Thread.sleep(250);
        } while (Instant.now().isBefore(deadline));
        throw new AssertionError(logs);
    }

    private String checked(Duration timeout, String logName, String... command) throws Exception {
        Path log = work.resolve(logName + ".log");
        Process process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile()).start();
        if (!process.waitFor(timeout.toSeconds(), TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError("Command timed out: " + command[0] + ". Log: " + log);
        }
        String output = Files.readString(log);
        assertEquals(0, process.exitValue(), output);
        return output;
    }

    @After("@staging-image")
    public void stopContainer() throws Exception {
        if (work == null) return;
        var stop = new ProcessBuilder("podman", "stop", "-t", "2", container)
                .redirectErrorStream(true).redirectOutput(work.resolve("container-stop.log").toFile()).start();
        if (!stop.waitFor(10, TimeUnit.SECONDS)) stop.destroyForcibly();
    }
}
