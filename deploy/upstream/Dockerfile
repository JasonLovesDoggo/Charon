FROM alpine:3.22

RUN apk add --no-cache openssh-server shadow \
  && adduser -D -s /bin/sh demo \
  && echo "demo:demo" | chpasswd \
  && mkdir -p /run/sshd

COPY deploy/upstream/sshd_config /etc/ssh/sshd_config
COPY deploy/upstream/entrypoint.sh /usr/local/bin/upstream-entrypoint.sh
COPY deploy/upstream/motd /etc/motd

# Lab seed data for destructive-command and credential-access drills, kept as
# real files under deploy/upstream/seed/ so they are easy to read and edit. The
# scripts carry their own executable bit (git tracks it); the fake credentials
# stay world-readable, which is fine for throwaway lab data.
COPY --chown=demo:demo deploy/upstream/seed/ /home/demo/

EXPOSE 22
ENTRYPOINT ["/usr/local/bin/upstream-entrypoint.sh"]
