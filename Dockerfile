# Stage 1: Build from source through Maven
FROM maven:3.9-eclipse-temurin-21-alpine AS builder

WORKDIR /build

# Copy pom.xml files
COPY pom.xml .
COPY .mvn/magrathea-platform.xml .mvn/magrathea-platform.xml
COPY bootstrap-application/pom.xml ./bootstrap-application/
COPY trust-engine-kms-domain/pom.xml ./trust-engine-kms-domain/
COPY trust-engine-kms-application/pom.xml ./trust-engine-kms-application/
COPY trust-engine-kms-infrastructure/pom.xml ./trust-engine-kms-infrastructure/
COPY trust-engine-x509-domain/pom.xml ./trust-engine-x509-domain/
COPY trust-engine-x509-application/pom.xml ./trust-engine-x509-application/
COPY trust-engine-x509-infrastructure/pom.xml ./trust-engine-x509-infrastructure/

# Copy source directories
COPY bootstrap-application/src ./bootstrap-application/src/
COPY trust-engine-kms-domain/src ./trust-engine-kms-domain/src/
COPY trust-engine-kms-application/src ./trust-engine-kms-application/src/
COPY trust-engine-kms-infrastructure/src ./trust-engine-kms-infrastructure/src/
COPY trust-engine-x509-domain/src ./trust-engine-x509-domain/src/
COPY trust-engine-x509-application/src ./trust-engine-x509-application/src/
COPY trust-engine-x509-infrastructure/src ./trust-engine-x509-infrastructure/src/

# Build and package (skip tests for image build)
RUN mvn package -DskipTests --no-transfer-progress

# Stage 2: Minimal JRE runtime
FROM eclipse-temurin:21-jre-alpine AS runtime

WORKDIR /app

# Copy only the bootstrapped application JAR
COPY --from=builder /build/bootstrap-application/target/*.jar app.jar

# Expose port
EXPOSE 8080

# Healthcheck — uses /actuator/health endpoint via wget
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/actuator/health || exit 1

ENTRYPOINT ["java", "-jar", "app.jar"]
