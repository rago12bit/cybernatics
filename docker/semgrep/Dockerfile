# Stage 1: fetch community rules at BUILD time from a pinned commit. They are never committed or
# redistributed: Semgrep Rules License v1.0 allows internal business use only (ADR-006).
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS rules
ARG RULES_REV=a84ff9cc2453ca91d581380de4b8b3f272f6f4be
RUN apk add --no-cache git \
 && git clone -q https://github.com/semgrep/semgrep-rules /src \
 && git -C /src checkout -q "$RULES_REV" \
 && mkdir /rules \
 && for d in python javascript typescript go java; do cp -R "/src/$d" "/rules/$d"; done \
 && cp /src/LICENSE /rules/LICENSE

# Stage 2: one file per language instead of hundreds (see merge-rules.py: ~25 s less start-up per scan).
FROM semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40 AS merged
COPY --from=rules /rules /rules-src
COPY merge-rules.py /merge-rules.py
RUN python3 /merge-rules.py /rules-src /rules

FROM semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40
COPY --from=merged /rules /rules
COPY --from=rules /rules/LICENSE /rules/LICENSE
RUN adduser -D -u 10001 scanner
USER 10001
# Sandbox has a read-only rootfs and no network: keep all state in /tmp, never phone home.
ENV HOME=/tmp SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0
ENTRYPOINT ["semgrep"]
