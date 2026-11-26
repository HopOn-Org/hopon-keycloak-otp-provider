
# Stage 1: Build the Java SPI
FROM maven:3.9-eclipse-temurin-21 AS builder

WORKDIR /build

COPY pom.xml .

RUN mvn -B dependency:go-offline

COPY src ./src

RUN mvn -B clean verify


# Stage 2: Build Keycloak with PostgreSQL
FROM quay.io/keycloak/keycloak:26.8.2

# Use PostgreSQL instead of the built-in H2 database
ENV KC_DB=postgres

# Install the custom HopOn Java SPI
COPY --from=builder \
    --chown=keycloak:keycloak \
    /build/target/hopon-keycloak-otp-provider-1.0.0.jar \
    /opt/keycloak/providers/hopon-keycloak-otp-provider.jar

# Rebuild Keycloak with PostgreSQL and custom SPI
RUN /opt/keycloak/bin/kc.sh build

ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
