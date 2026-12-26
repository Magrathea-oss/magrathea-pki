# The root reactor must be present even when packaging only the bootstrap module.
FROM docker.io/library/maven:3.9.11-eclipse-temurin-21@sha256:6fdc855a6ed81d288ca7ca37ac6ff5e9308b612485c0801d70b25a858c83d237 AS builder

WORKDIR /build
COPY . .
ARG SOURCE_DATE_EPOCH=1796256000
ARG MAVEN_OFFLINE=false
RUN if [ "$MAVEN_OFFLINE" = true ]; then offline=-o; else offline=; fi; \
    mvn $offline -B --no-transfer-progress \
      -Dproject.build.outputTimestamp="$SOURCE_DATE_EPOCH" \
      -pl bootstrap-application -am -DskipTests package
# Normalize profile entries before copying them into the final image layer.
RUN find /build/config/profiles -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

FROM docker.io/library/eclipse-temurin:21-jre@sha256:ca73b4d3961703d6d7830a4361f49ef0478f8f28b39defc07bb72f4cc7f834f6 AS runtime

WORKDIR /app
COPY --from=builder /build/bootstrap-application/target/bootstrap-application-1.0.0-SNAPSHOT.jar app.jar
COPY --from=builder /build/config/profiles /app/profiles
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/actuator/health || exit 1
ENTRYPOINT ["java", "-jar", "app.jar"]
