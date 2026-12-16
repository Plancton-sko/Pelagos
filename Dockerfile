FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
COPY pkg pkg
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /palagos-server ./cmd/palagos-server

FROM alpine:3.22
RUN apk add --no-cache tor su-exec tini && adduser -D -H -u 10001 palagos
COPY --from=build /palagos-server /usr/local/bin/
COPY torrc /etc/tor/torrc
COPY entrypoint.sh /entrypoint.sh
VOLUME /var/lib/tor /var/lib/palagos
# The relay itself must answer; Tor's health is watched by the entrypoint, which stops the
# container if Tor exits.
HEALTHCHECK --interval=30s --timeout=10s --start-period=3m CMD ["palagos-server", "-probe", "127.0.0.1:8080"]
# tini reaps processes and passes signals to the whole process group.
ENTRYPOINT ["/sbin/tini", "-g", "--", "/entrypoint.sh"]
