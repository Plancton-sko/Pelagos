FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
COPY pkg pkg
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /palagos-server ./cmd/palagos-server

FROM alpine:3.22
RUN apk add --no-cache tor
COPY --from=build /palagos-server /usr/local/bin/
COPY entrypoint.sh /entrypoint.sh
VOLUME /var/lib/tor /var/lib/palagos
ENTRYPOINT ["/entrypoint.sh"]
