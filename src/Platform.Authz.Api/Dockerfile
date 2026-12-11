# syntax=docker/dockerfile:1.7
# Stage 1: Restore, Partial IL Trim, Compressed Single-File Publish & Native .so Strip
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0-noble AS build
ARG BUILDARCH
ARG TARGETARCH
WORKDIR /src

# Public Docker images always build pure Sentinel OSS (ee/ is never copied or compiled)
COPY Directory.Build.props ./
COPY src/Platform.Authz.Contracts/Platform.Authz.Contracts.csproj src/Platform.Authz.Contracts/
COPY src/Platform.Authz.Domain/Platform.Authz.Domain.csproj src/Platform.Authz.Domain/
COPY src/Platform.Authz.Application/Platform.Authz.Application.csproj src/Platform.Authz.Application/
COPY src/Platform.Authz.Engines.Cedar/Platform.Authz.Engines.Cedar.csproj src/Platform.Authz.Engines.Cedar/
COPY src/Platform.Authz.Infrastructure/Platform.Authz.Infrastructure.csproj src/Platform.Authz.Infrastructure/
COPY src/Platform.Authz.Api/Platform.Authz.Api.csproj src/Platform.Authz.Api/

RUN --mount=type=cache,id=nuget-${TARGETARCH},target=/root/.nuget/packages,sharing=locked \
    RID=$([ "$TARGETARCH" = "arm64" ] && echo "linux-arm64" || echo "linux-x64") && \
    dotnet restore src/Platform.Authz.Api/Platform.Authz.Api.csproj -r $RID -p:SentinelEdition=oss

COPY src/ src/

RUN --mount=type=cache,id=nuget-${TARGETARCH},target=/root/.nuget/packages,sharing=locked \
    set -e && \
    RID=$([ "$TARGETARCH" = "arm64" ] && echo "linux-arm64" || echo "linux-x64") && \
    dotnet publish src/Platform.Authz.Api/Platform.Authz.Api.csproj \
      -c Release -r $RID --self-contained true \
      -p:SentinelEdition=oss \
      -p:PublishTrimmed=true -p:TrimMode=partial \
      -p:JsonSerializerIsReflectionEnabledByDefault=true \
      -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true \
      -p:IncludeNativeLibrariesForSelfExtract=false \
      -p:InvariantGlobalization=true \
      -p:DebuggerSupport=false \
      -p:MetadataUpdaterSupport=false \
      -p:EnableUnsafeBinaryFormatterSerialization=false \
      -p:UseSystemResourceKeys=true \
      -p:DebugType=none -p:DebugSymbols=false \
      -o /out && \
    if [ "$TARGETARCH" = "$BUILDARCH" ]; then find /out -name "*.so" -exec strip --strip-unneeded {} + 2>/dev/null || true; fi && \
    rm -f /out/*.pdb /out/*.dbg /out/appsettings.Development.json

# Stage 2: ~16 MB Distroless Ubuntu 24.04 Chiseled Runtime-Deps (glibc + libssl3 + non-root UID 1654)
FROM mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled AS final
WORKDIR /app
ENV DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 \
    ASPNETCORE_URLS=http://+:8080
COPY --from=build --chown=1654:1654 /out ./
USER 1654
EXPOSE 8080 8081
ENTRYPOINT ["/app/Platform.Authz.Api"]
