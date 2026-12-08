FROM --platform=$BUILDPLATFORM node:24-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27.3-bookworm@sha256:dc0963f32053e4bc451d24d87e3892d42d01021b61f093e98eb95c0352bb84b0 AS build
WORKDIR /src
ENV GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
ARG TARGETOS
ARG TARGETARCH
ARG ENGINE_VERSION=local
ENV CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH
RUN go build -trimpath -ldflags "-s -w -X github.com/sudabon/whiteknight/internal/report.EngineVersion=$ENGINE_VERSION" -o /out/wk-server ./cmd/server \
    && go build -trimpath -ldflags "-s -w" -o /out/wk-entrypoint ./cmd/wk-entrypoint

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
ARG SEMGREP_VERSION
COPY build/semgrep/requirements.txt /opt/whiteknight/semgrep-requirements.txt
RUN locked_version="$(sed -n 's/^semgrep==\([^ ]*\).*/\1/p' /opt/whiteknight/semgrep-requirements.txt)" \
    && test -n "$locked_version" \
    && test "$SEMGREP_VERSION" = "$locked_version" \
    && pip install --disable-pip-version-check --no-cache-dir --require-hashes -r /opt/whiteknight/semgrep-requirements.txt \
    && groupadd --gid 10001 whiteknight \
    && useradd --uid 10001 --gid whiteknight --no-create-home --home-dir /tmp whiteknight
COPY --from=build /out/wk-server /out/wk-entrypoint /usr/local/bin/
COPY --from=web /src/web/dist/ /opt/whiteknight/web/
ENV WK_WEB_DIR=/opt/whiteknight/web \
    WK_SEMGREP_MIN_VERSION=$SEMGREP_VERSION \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/tmp \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0
USER 10001:10001
HEALTHCHECK --interval=5s --timeout=4s --start-period=15s --retries=12 \
  CMD ["python", "-c", "import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).status == 200"]
ENTRYPOINT ["/usr/local/bin/wk-entrypoint"]
CMD ["serve"]
