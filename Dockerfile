# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod main.go findings.go page.html style.css ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -buildid=" -o /tls-lens .

FROM scratch
COPY --from=build --chmod=0555 /tls-lens /tls-lens
COPY --from=build --chmod=0444 /usr/local/go/LICENSE /LICENSE.go
USER 65532:65532
EXPOSE 8443
ENV LISTEN_ADDR=:8443 TLS_CERT_FILE=/certs/fullchain.pem TLS_KEY_FILE=/certs/privkey.pem
ENTRYPOINT ["/tls-lens"]
