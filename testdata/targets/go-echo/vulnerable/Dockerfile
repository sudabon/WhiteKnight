# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/ordersapi .

FROM alpine:3.22
RUN adduser -D -H -u 10001 app
COPY --from=build /out/ordersapi /usr/local/bin/ordersapi
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=2s --timeout=3s --retries=30 CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/ordersapi"]
