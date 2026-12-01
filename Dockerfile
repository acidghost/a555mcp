# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

FROM scratch
ARG TARGETARCH
COPY --chmod=0755 dist/a555mcp-${TARGETARCH} /usr/local/bin/a555mcp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/a555mcp"]
