# A machine-pool guest: the released daemon plus a shell to run commands in.
ARG COBORDUM_IMAGE=cobordum:e2e
FROM ${COBORDUM_IMAGE} AS cobordum
FROM busybox:1.37-musl@sha256:ab3c17bffe320906cb217e1ef8d840a2c188a4a133b53216f6f10acb6360981d
COPY --from=cobordum /usr/local/bin/cobordum-daemon /usr/local/bin/cobordum-daemon
USER 65532:65532
WORKDIR /tmp
ENV HOME=/tmp COBORDUM_DAEMON_STATE_DIR=/tmp/daemon
ENTRYPOINT ["/usr/local/bin/cobordum-daemon"]
