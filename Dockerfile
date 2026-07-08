# KubeGuard Dockerfile (minimal)
# Build: make build-linux && docker build -t kubeguard:latest .
FROM alpine:3.20
COPY bin/kubeguard /usr/local/bin/kubeguard
ENTRYPOINT ["/usr/local/bin/kubeguard"]
CMD ["--debug"]
