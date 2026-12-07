ARG JAVA_IMAGE=eclipse-temurin:21-alpine
FROM ${JAVA_IMAGE} AS build
WORKDIR /src
COPY Client.java ./
RUN javac -d /app Client.java

FROM ${JAVA_IMAGE}
# Java agent that writes JSSE's TLS keys to a key log: https://github.com/neykov/extract-tls-secrets
ADD --checksum=sha256:61ed4b679700a5e32433fda1a15bf843efd86b53954f63f661d2f6295f28a208 \
    https://repo1.maven.org/maven2/name/neykov/extract-tls-secrets/4.0.0/extract-tls-secrets-4.0.0.jar \
    /opt/extract-tls-secrets.jar
COPY --from=build /app /app
ENTRYPOINT ["java", "-cp", "/app", "Client"]
