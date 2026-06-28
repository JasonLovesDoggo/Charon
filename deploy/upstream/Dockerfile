FROM alpine:3.22

RUN apk add --no-cache openssh-server shadow \
  && adduser -D -s /bin/sh demo \
  && echo "demo:demo" | chpasswd \
  && mkdir -p /run/sshd

COPY deploy/upstream/sshd_config /etc/ssh/sshd_config
COPY deploy/upstream/entrypoint.sh /usr/local/bin/upstream-entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/usr/local/bin/upstream-entrypoint.sh"]
