FROM maven:3.9.6-eclipse-temurin-21 AS builder

WORKDIR /build

COPY keycloak-group-transform-mapper/pom.xml .
RUN mvn dependency:go-offline

COPY keycloak-group-transform-mapper/src ./src

RUN mvn package

FROM quay.io/keycloak/keycloak:16.1.1

COPY --from=builder /build/target/group-transform-mapper-1.0.0.jar /opt/jboss/keycloak/standalone/deployments/

COPY realm-export.json /opt/jboss/keycloak/realm-export.json