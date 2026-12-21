# opensca-go 主服务镜像（Phase 0 骨架：内部 API + 任务注册表 + sidecar 反代）。
# 外部工具（trivy/osv-scanner/jelly 等）在 Phase 2 接入扫描核心时再分层挂载。
FROM golang:1.22 AS build
WORKDIR /src
COPY go.mod ./
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w -X main.buildVersion=${VERSION}" -o /out/opensca-go ./cmd/opensca-go

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/opensca-go /usr/local/bin/opensca-go
EXPOSE 8000
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/opensca-go", "serve"]
