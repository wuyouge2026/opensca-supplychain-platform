FROM public.ecr.aws/docker/library/maven:3.9.9-eclipse-temurin-21 AS builder
WORKDIR /workspace

COPY pom.xml .
RUN --mount=type=cache,target=/root/.m2 mvn -B -ntp dependency:go-offline

COPY src ./src
RUN --mount=type=cache,target=/root/.m2 mvn -B -ntp package -DskipTests

FROM public.ecr.aws/docker/library/eclipse-temurin:21-jre
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /workspace/target/spring-api-0.1.0.jar /app/app.jar

# A-10：构建标识进镜像——标签可追溯、/app/BUILD_INFO 供 /api/health 或运维排查读取
ARG GIT_SHA=unknown
ARG BUILD_TIME=unknown
LABEL org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_TIME}" \
      org.opencontainers.image.title="opensca-spring-api"
RUN echo "git_sha=${GIT_SHA}\nbuild_time=${BUILD_TIME}\nversion=0.1.0" > /app/BUILD_INFO

EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
