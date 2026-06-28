FROM alpine:3.22

RUN apk add --no-cache openssh-server shadow \
  && adduser -D -s /bin/sh demo \
  && echo "demo:demo" | chpasswd \
  && mkdir -p /run/sshd

COPY sshd_config /etc/ssh/sshd_config

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
