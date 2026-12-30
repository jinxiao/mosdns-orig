FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN test -s /etc/ssl/certs/ca-certificates.crt
COPY mosdns /usr/bin/mosdns
WORKDIR /etc/mosdns
ENTRYPOINT ["/usr/bin/mosdns"]
CMD ["start", "-c", "config.yaml"]
