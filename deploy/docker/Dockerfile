# Bower collector, published as a Native AOT executable (no .NET runtime in the image).
# Build on the runner's native platform and cross-compile for TARGETARCH (no QEMU): the
# -aot SDK image carries the native toolchain; aot-cross-deps.sh adds the target one.
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:11.0.100-resolute-aot@sha256:3ef61181bedfffc5bbf47d015df0c754b58192d4e893fdda311172f596236d14 AS build
ARG TARGETARCH
ARG BUILDARCH
# Cross-architecture builds (e.g. arm64 on an amd64 runner) need the target toolchain.
COPY deploy/docker/aot-cross-deps.sh /usr/local/bin/aot-cross-deps.sh
RUN sh /usr/local/bin/aot-cross-deps.sh "$BUILDARCH" "$TARGETARCH"
WORKDIR /src
COPY . .
RUN dotnet restore src/Bower.Collector/Bower.Collector.csproj --locked-mode
# RID follows the target platform so the native binary and SQLite match the runtime image.
# Release version (docs/operations/release-versioning.md); unset builds are <VERSION>-dev.0.
ARG BOWER_VERSION=
ARG BOWER_BUILD_NUMBER=
RUN RID="linux-$([ "$TARGETARCH" = "arm64" ] && echo arm64 || echo x64)" \
    && BowerVersion="$BOWER_VERSION" BowerBuildNumber="$BOWER_BUILD_NUMBER" dotnet publish src/Bower.Collector/Bower.Collector.csproj \
        --configuration Release \
        --no-restore \
        --runtime "$RID" \
        --output /app \
    && rm -f /app/*.dbg /app/*.pdb \
    && mkdir -p /state/lib /state/spool

# Chiseled runtime-deps: no shell, no package manager, no ICU (InvariantGlobalization).
FROM mcr.microsoft.com/dotnet/runtime-deps:11.0.0-resolute-chiseled@sha256:6f6dde9333aee4931d59d4aae8638151764dca2ca919962b05b291ec44e39cce AS runtime
ARG BOWER_VERSION=
LABEL org.opencontainers.image.version="${BOWER_VERSION}"
WORKDIR /app
COPY --from=build /app .
COPY policies ./policies
COPY --from=build --chown=1654:1654 /state/lib /var/lib/bower
COPY --from=build --chown=1654:1654 /state/spool /var/spool/bower
USER 1654:1654
# Bower sets its own listen URL; clear the base image default to avoid an override warning.
ENV ASPNETCORE_HTTP_PORTS= \
    BOWER_LISTEN_URL=http://0.0.0.0:4319 \
    BOWER_QUEUE_PATH=/var/lib/bower/queue.db \
    BOWER_POLICY_DIRECTORY=/app/policies/default \
    DOTNET_gcServer=0
EXPOSE 4319
VOLUME ["/var/lib/bower", "/var/spool/bower"]
ENTRYPOINT ["/app/Bower.Collector"]
