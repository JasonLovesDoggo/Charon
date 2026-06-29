FROM golang:1.26-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/charon ./cmd/charon
RUN CGO_ENABLED=0 go build -o /out/charon-analyzer ./cmd/charon-analyzer

FROM alpine:3.22

RUN apk add --no-cache ca-certificates openssh-client
COPY --from=build /out/charon /usr/local/bin/charon
COPY --from=build /out/charon-analyzer /usr/local/bin/charon-analyzer
COPY deploy/proxy-entrypoint.sh /usr/local/bin/proxy-entrypoint.sh
ENTRYPOINT ["/usr/local/bin/proxy-entrypoint.sh"]
