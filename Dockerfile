FROM golang:1.26-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/charon ./cmd/charon

FROM alpine:3.22

RUN apk add --no-cache ca-certificates openssh-client
COPY --from=build /out/charon /usr/local/bin/charon
COPY deploy/proxy-entrypoint.sh /usr/local/bin/proxy-entrypoint.sh
ENTRYPOINT ["/usr/local/bin/proxy-entrypoint.sh"]
