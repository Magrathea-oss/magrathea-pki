FROM docker.io/library/maven:3.9.11-eclipse-temurin-21@sha256:6fdc855a6ed81d288ca7ca37ac6ff5e9308b612485c0801d70b25a858c83d237 AS build

WORKDIR /build
COPY . .
ARG SOURCE_DATE_EPOCH
RUN mvn -o -B --no-transfer-progress -Dmaven.repo.local=/maven-cache \
    -Dmaven.test.skip=true -Dproject.build.outputTimestamp="$SOURCE_DATE_EPOCH" \
    -pl assembly/pki-kms-server-api -am package

FROM docker.io/library/eclipse-temurin:21-jre@sha256:ca73b4d3961703d6d7830a4361f49ef0478f8f28b39defc07bb72f4cc7f834f6 AS runtime

WORKDIR /app
COPY --from=build /build/bootstrap-application/target/bootstrap-application-1.0.0-SNAPSHOT.jar /app/magrathea-pki.jar
COPY config/profiles /app/profiles
ENV JAVA_TOOL_OPTIONS="-XX:-UsePerfData"
RUN printf '%s\n' 'magrathea:x:10001:' >> /etc/group \
    && printf '%s\n' 'magrathea:!:10001:10001:Magrathea PKI:/nonexistent:/usr/sbin/nologin' >> /etc/passwd
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/magrathea-pki.jar"]
