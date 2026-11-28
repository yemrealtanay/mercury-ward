# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Stage 1: download the scanning tools at pinned versions and verify them.
# Nothing from this stage reaches the final image except the verified files.
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS tools

ARG TARGETARCH=amd64

# ProjectDiscovery tools: official GitHub release zips. The SHA-256 values are
# copied from each release's <tool>_<version>_checksums.txt; a mismatch fails
# the build. To upgrade: change the version AND both checksums.
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
ARG HTTPX_VERSION=1.12.0
ARG HTTPX_SHA256_AMD64=9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76
ARG HTTPX_SHA256_ARM64=fd7b123c1dfbc3d69f19f524e4eebcd6ec06b9a6cbd56813c76f11645197331e
ARG DNSX_VERSION=1.3.1
ARG DNSX_SHA256_AMD64=438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533
ARG DNSX_SHA256_ARM64=dd657dd1ccee5e137eca2dbad0e97dbd067555f744adb97efcda774f1b2fbde1
ARG SUBFINDER_VERSION=2.17.0
ARG SUBFINDER_SHA256_AMD64=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37
ARG SUBFINDER_SHA256_ARM64=24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190

# testssl.sh: git tag, checked against the commit it must point to (a moved
# tag fails the build).
ARG TESTSSL_TAG=v3.2.5
ARG TESTSSL_COMMIT=4f17be931a9d60f3f987975aea8221f1a8eaf7aa

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

RUN set -eu; \
    case "$TARGETARCH" in amd64|arm64) ;; *) echo "unsupported arch $TARGETARCH" >&2; exit 1;; esac; \
    fetch() { \
        name="$1"; version="$2"; sha_amd64="$3"; sha_arm64="$4"; \
        if [ "$TARGETARCH" = "amd64" ]; then sha="$sha_amd64"; else sha="$sha_arm64"; fi; \
        zip="${name}_${version}_linux_${TARGETARCH}.zip"; \
        curl -fsSL --proto '=https' --tlsv1.2 -o "$zip" \
            "https://github.com/projectdiscovery/${name}/releases/download/v${version}/${zip}"; \
        echo "${sha}  ${zip}" | sha256sum -c -; \
        unzip -q -o "$zip" "$name" -d /out/bin; \
        chmod 0755 "/out/bin/$name"; \
        rm "$zip"; \
    }; \
    mkdir -p /out/bin; \
    fetch nuclei    "$NUCLEI_VERSION"    "$NUCLEI_SHA256_AMD64"    "$NUCLEI_SHA256_ARM64"; \
    fetch httpx     "$HTTPX_VERSION"     "$HTTPX_SHA256_AMD64"     "$HTTPX_SHA256_ARM64"; \
    fetch dnsx      "$DNSX_VERSION"      "$DNSX_SHA256_AMD64"      "$DNSX_SHA256_ARM64"; \
    fetch subfinder "$SUBFINDER_VERSION" "$SUBFINDER_SHA256_AMD64" "$SUBFINDER_SHA256_ARM64"

RUN set -eu; \
    git clone --quiet --depth 1 --branch "$TESTSSL_TAG" \
        https://github.com/testssl/testssl.sh.git /out/testssl; \
    actual="$(git -C /out/testssl rev-parse HEAD)"; \
    if [ "$actual" != "$TESTSSL_COMMIT" ]; then \
        echo "testssl.sh $TESTSSL_TAG is $actual, expected $TESTSSL_COMMIT" >&2; exit 1; \
    fi; \
    rm -rf /out/testssl/.git /out/testssl/doc /out/testssl/t /out/testssl/utils /out/testssl/Dockerfile*

# ---------------------------------------------------------------------------
# Stage 2: the application image (web and worker).
# ---------------------------------------------------------------------------
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    # nuclei: never download the public template set. It runs only the
    # selected templates in scanners/nuclei_templates/ (S2-05);
    # scanners/tools.py also passes -duc.
    DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true

# testssl.sh runtime: bash, openssl, dig/host, hexdump, ps.
# WeasyPrint (PDF reports, S2-06): Pango, HarfBuzz subsetting and local fonts
# (reports never load fonts from the network).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bind9-dnsutils bsdextrautils openssl procps \
        libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 \
        fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# Own directory, not /usr/local/bin: pip installs Python console scripts
# there (the "httpx" Python package, a checkdmarc dependency, ships an
# "httpx" command that would shadow ProjectDiscovery's httpx).
# scanners/tools.py looks tools up only in /opt/mercuryward-tools/bin.
COPY --from=tools /out/bin/ /opt/mercuryward-tools/bin/
COPY --from=tools /out/testssl/ /opt/testssl/
RUN ln -s /opt/testssl/testssl.sh /opt/mercuryward-tools/bin/testssl.sh

WORKDIR /app

RUN useradd --create-home --uid 1000 --shell /bin/bash appuser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

# Default for production; docker-compose overrides for local dev
CMD ["gunicorn", "mercuryward.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "3"]
