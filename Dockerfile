FROM maven:3.9-eclipse-temurin-21 AS builder

WORKDIR /build

COPY pom.xml .

RUN mvn -B dependency:go-offline

COPY src ./src

RUN mvn -B clean verify


FROM quay.io/keycloak/keycloak:26.8.2

COPY --from=builder \
    --chown=keycloak:keycloak \
    /build/target/hopon-keycloak-otp-provider-1.0.0.jar \
    /opt/keycloak/providers/hopon-keycloak-otp-provider.jar

RUN /opt/keycloak/bin/kc.sh build

ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
