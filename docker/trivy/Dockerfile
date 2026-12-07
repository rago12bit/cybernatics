FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
# Vulnerability DB is baked in at build time: the sandbox has no network at run time (ADR-002).
# Rebuild the image to refresh it (CI does this on a schedule; see docs/platform-support.md).
RUN trivy fs --cache-dir /db --download-db-only --no-progress /tmp \
 && chmod -R a+rwX /db
USER 10001
ENTRYPOINT ["trivy"]
