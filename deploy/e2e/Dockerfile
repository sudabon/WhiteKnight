FROM --platform=$BUILDPLATFORM golang:1.27.3-bookworm@sha256:dc0963f32053e4bc451d24d87e3892d42d01021b61f093e98eb95c0352bb84b0 AS build
WORKDIR /src
ENV GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY testdata/targets/conformance/go.mod testdata/targets/conformance/go.sum ./testdata/targets/conformance/
RUN cd testdata/targets/conformance && go mod download
COPY internal/ ./internal/
COPY test/e2e/ ./test/e2e/
COPY testdata/targets/ ./testdata/targets/
RUN cd testdata/targets/conformance && go run ./cmd/pack -root .. -out /out/dist
ARG TARGETOS
ARG TARGETARCH
ENV CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH
RUN go build -trimpath -ldflags "-s -w" -o /out/wk-fake-llm ./test/e2e/cmd/wk-fake-llm \
    && go build -trimpath -ldflags "-s -w" -o /out/wk-canary ./test/e2e/cmd/wk-canary \
    && go test -c -tags e2e -trimpath -o /out/wk-e2e.test ./test/e2e

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
COPY --from=build /out/wk-fake-llm /out/wk-canary /out/wk-e2e.test /usr/local/bin/
COPY --from=build /out/dist/ /e2e/dist/
COPY testdata/targets/manifest.yaml /e2e/manifest.yaml
WORKDIR /e2e
CMD ["/usr/local/bin/wk-e2e.test", "-test.v", "-test.timeout", "60m"]
