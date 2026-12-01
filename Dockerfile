# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Two images from one Dockerfile:
#
#   full  the default: everything, including Chrome Headless Shell for the
#         browser-based privacy scanners. Local development, the lab, CI and
#         the Railway worker (MW_IMAGE_VARIANT=full, docs/deploy-railway.md).
#   app   the same application without the browser and its libraries, for
#         processes that never open a page (web and beat on Railway) or hosts
#         where Chromium's sandbox cannot start. The browser-based scanners
#         then refuse with a clear reason in checks_skipped; Chromium never
#         runs with --no-sandbox.
#
# Which one is built:
#   MW_IMAGE_VARIANT=app|full (build argument) wins;
#   otherwise "app" when RAILWAY_ENVIRONMENT_NAME is set (Railway passes its
#   variables to the build as build arguments when they are declared here);
#   otherwise "full". `docker build --target variant-app .` also works.
# ---------------------------------------------------------------------------
ARG RAILWAY_ENVIRONMENT_NAME=""
ARG MW_IMAGE_VARIANT=""
ARG MW_AUTO_VARIANT=${RAILWAY_ENVIRONMENT_NAME:+app}
ARG MW_SELECTED_VARIANT=${MW_IMAGE_VARIANT:-${MW_AUTO_VARIANT:-full}}

# ---------------------------------------------------------------------------
# Stage: download the scanning tools at pinned versions and verify them.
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
# Stage: download the browser (full image only; the app image never builds
# this stage).
#
# Chrome Headless Shell for the privacy scanners (S4-01, scanners/browser.py),
# from Google's official Chrome for Testing bucket. It is the exact build that
# Playwright $PLAYWRIGHT_VERSION (requirements.txt) expects as revision
# $PLAYWRIGHT_CHROMIUM_REVISION, so "playwright install" (which would download
# without a checksum) is never run. To upgrade: bump playwright in
# requirements.txt, then copy the version and revision from
# "playwright install --dry-run --only-shell chromium" and recompute the
# SHA-256. amd64 only: Chrome for Testing has no linux arm64 build; on arm64
# the directory stays empty and the privacy scanners fail safely.
# ---------------------------------------------------------------------------
FROM tools AS browser-download

ARG TARGETARCH=amd64
ARG CHROME_HEADLESS_SHELL_VERSION=159.0.8154.6
ARG CHROME_HEADLESS_SHELL_SHA256_AMD64=77a6442fd3c8acd3bef9e1067fc26f5ef464277d22f0e8cb58dc3e4077a3e458
ARG PLAYWRIGHT_CHROMIUM_REVISION=1255

RUN set -eu; \
    dir="/out/ms-playwright/chromium_headless_shell-${PLAYWRIGHT_CHROMIUM_REVISION}"; \
    mkdir -p /out/ms-playwright; \
    if [ "$TARGETARCH" = "amd64" ]; then \
        curl -fsSL --proto '=https' --tlsv1.2 -o shell.zip \
            "https://storage.googleapis.com/chrome-for-testing-public/${CHROME_HEADLESS_SHELL_VERSION}/linux64/chrome-headless-shell-linux64.zip"; \
        echo "${CHROME_HEADLESS_SHELL_SHA256_AMD64}  shell.zip" | sha256sum -c -; \
        mkdir -p "$dir"; \
        unzip -q shell.zip -d "$dir"; \
        rm shell.zip "$dir"/chrome-headless-shell-linux64/*.deps; \
        touch "$dir/INSTALLATION_COMPLETE" "$dir/DEPENDENCIES_VALIDATED"; \
    fi

# ---------------------------------------------------------------------------
# Stage: runtime base shared by both images (web, worker and beat).
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    # nuclei: never download the public template set. It runs only the
    # selected templates in scanners/nuclei_templates/ (S2-05);
    # scanners/tools.py also passes -duc.
    DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true \
    # Playwright (S4-01): use the checksum-verified browser of the full
    # image, never download one at run time.
    PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright \
    PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1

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

# ---------------------------------------------------------------------------
# Stage: base plus the browser (full image only).
# Chrome Headless Shell (S4-01): the shared libraries it links against, plus
# Liberation fonts so pages lay out as in a normal browser.
# ---------------------------------------------------------------------------
FROM base AS browser-base

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libnss3 libnspr4 libatk1.0-0t64 libatk-bridge2.0-0t64 libatspi2.0-0t64 \
        libcups2t64 libdbus-1-3 libdrm2 libgbm1 libxkbcommon0 libasound2t64 \
        libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libxext6 libx11-6 libxcb1 \
        libcairo2 libexpat1 libudev1 fonts-liberation \
    && rm -rf /var/lib/apt/lists/*

COPY --from=browser-download /out/ms-playwright/ /opt/ms-playwright/

# ---------------------------------------------------------------------------
# The two images. The steps after FROM are the same in both; keep them in
# step. collectstatic runs with throw-away production-like values so that the
# hashed, compressed files and their manifest are in the image (WhiteNoise
# serves them when DEBUG is False). Nothing from that run is kept but the
# files in /app/staticfiles.
# ---------------------------------------------------------------------------
FROM base AS variant-app

ENV MW_IMAGE_VARIANT=app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(64))')" \
    DEBUG=False ALLOWED_HOSTS=build.invalid WEB_CSRF_TRUSTED_ORIGINS=https://build.invalid \
    python manage.py collectstatic --noinput -v 0 \
    && chown -R appuser:appuser /app

USER appuser
EXPOSE 8000
# Web by default; the worker and beat services pass "worker" / "beat"
# (docker/start.sh). docker-compose.yml sets its own commands for local dev.
CMD ["sh", "/app/docker/start.sh", "web"]


FROM browser-base AS variant-full

ENV MW_IMAGE_VARIANT=full

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(64))')" \
    DEBUG=False ALLOWED_HOSTS=build.invalid WEB_CSRF_TRUSTED_ORIGINS=https://build.invalid \
    python manage.py collectstatic --noinput -v 0 \
    && chown -R appuser:appuser /app

USER appuser
EXPOSE 8000
CMD ["sh", "/app/docker/start.sh", "web"]


# The image that is built when no --target is given (see the top of the file).
FROM variant-${MW_SELECTED_VARIANT}
