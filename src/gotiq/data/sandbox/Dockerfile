# Gotiq sandbox image. Build with `gotiq sandbox build` or let the first
# sandboxed run build it. Tools are used only inside the throwaway container.
FROM kalilinux/kali-rolling:latest

# Raise this together with IMAGE_VERSION in sandbox.py when users must rebuild.
LABEL co.gotiq.sandbox.version="5"

ENV DEBIAN_FRONTEND=noninteractive

ARG TARGETARCH
ARG OSV_SCANNER_VERSION=v2.8.1
ARG OPENGREP_VERSION=v2.2.0

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget git jq ripgrep less procps file xxd \
    python3 python3-pip python3-venv \
    dnsutils netcat-openbsd iproute2 iputils-ping whois \
    nmap sqlmap ffuf nuclei subfinder naabu whatweb wafw00f \
    httpx-toolkit katana gitleaks \
    && rm -rf /var/lib/apt/lists/*

# Kali ships ProjectDiscovery httpx as httpx-toolkit. Expose the usual name.
RUN test -x "$(command -v httpx-toolkit)" \
    && ln -sf "$(command -v httpx-toolkit)" /usr/local/bin/httpx \
    && test -x /usr/local/bin/httpx

# The distro nmap binary carries file capabilities and its wrapper adds
# --privileged, both of which fail under no-new-privileges as the non-root user.
# Plain connect scans (-sT) need no capabilities, so replace the wrapper.
RUN setcap -r /usr/lib/nmap/nmap \
    && printf '#!/bin/sh\nexec /usr/lib/nmap/nmap "$@"\n' > /usr/bin/nmap \
    && chmod 0755 /usr/bin/nmap \
    && test -x /usr/lib/nmap/nmap

# Pinned release binaries, selected by TARGETARCH and verified by sha256.
RUN set -eux; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "$arch" in \
        amd64) \
            osv_asset="osv-scanner_linux_amd64"; \
            osv_sha="57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f"; \
            opengrep_asset="opengrep_linux_x86"; \
            opengrep_sha="c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74" \
            ;; \
        arm64) \
            osv_asset="osv-scanner_linux_arm64"; \
            osv_sha="883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc"; \
            opengrep_asset="opengrep_linux_aarch64"; \
            opengrep_sha="135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca" \
            ;; \
        *) echo "unsupported architecture for pinned tools: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o "/tmp/${osv_asset}" \
        "https://github.com/google/osv-scanner/releases/download/${OSV_SCANNER_VERSION}/${osv_asset}"; \
    curl -fsSL -o /tmp/osv-scanner_SHA256SUMS \
        "https://github.com/google/osv-scanner/releases/download/${OSV_SCANNER_VERSION}/osv-scanner_SHA256SUMS"; \
    osv_expected="$(awk -v a="$osv_asset" '$2 == a {print $1}' /tmp/osv-scanner_SHA256SUMS)"; \
    test -n "$osv_expected"; \
    test "$osv_expected" = "$osv_sha"; \
    echo "${osv_expected}  /tmp/${osv_asset}" | sha256sum -c -; \
    install -m 0755 "/tmp/${osv_asset}" /usr/local/bin/osv-scanner; \
    curl -fsSL -o "/tmp/${opengrep_asset}" \
        "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/${opengrep_asset}"; \
    echo "${opengrep_sha}  /tmp/${opengrep_asset}" | sha256sum -c -; \
    install -m 0755 "/tmp/${opengrep_asset}" /usr/local/bin/opengrep; \
    rm -f "/tmp/${osv_asset}" "/tmp/${opengrep_asset}" /tmp/osv-scanner_SHA256SUMS; \
    test -x /usr/local/bin/osv-scanner; \
    test -x /usr/local/bin/opengrep

# Small offline wordlist and SAST rules so tools work without network access.
RUN mkdir -p /opt/gotiq/wordlists /opt/gotiq/rules \
    && printf '%s\n' \
        api admin api/debug/config api/orders/1 fetch openapi.json robots.txt \
        > /opt/gotiq/wordlists/small.txt \
    && printf '%s\n' \
        'rules:' \
        '  - id: gotiq-python-eval' \
        '    languages: [python]' \
        '    message: "Review eval call for untrusted input."' \
        '    severity: WARNING' \
        '    pattern: eval(...)' \
        '  - id: gotiq-python-exec' \
        '    languages: [python]' \
        '    message: "Review exec call for untrusted input."' \
        '    severity: WARNING' \
        '    pattern: exec(...)' \
        '  - id: gotiq-python-shell-true' \
        '    languages: [python]' \
        '    message: "Review subprocess call with shell=True."' \
        '    severity: WARNING' \
        '    pattern: subprocess.$F(..., shell=True, ...)' \
        '  - id: gotiq-js-innerhtml' \
        '    languages: [javascript, typescript]' \
        '    message: "Review innerHTML assignment for untrusted data."' \
        '    severity: WARNING' \
        '    pattern: $EL.innerHTML = $VAL' \
        '  - id: gotiq-js-child-process-exec' \
        '    languages: [javascript, typescript]' \
        '    message: "Review child_process exec call for untrusted input."' \
        '    severity: WARNING' \
        '    pattern: $CP.exec(...)' \
        > /opt/gotiq/rules/opengrep-minimal.yml \
    && test -s /opt/gotiq/wordlists/small.txt \
    && test -s /opt/gotiq/rules/opengrep-minimal.yml \
    && chmod 0644 /opt/gotiq/wordlists/small.txt /opt/gotiq/rules/opengrep-minimal.yml

RUN useradd -m -s /bin/bash pentester \
    && mkdir -p /opt/gotiq/nuclei-templates \
    && chown pentester:pentester /opt/gotiq/nuclei-templates

ENV HOME=/home/pentester
USER pentester

# Sandbox commands cannot download anything during a scan, so the templates ship
# with the image. Rebuild with `gotiq sandbox build` to refresh them.
RUN nuclei -update-templates -silent && test "$(nuclei -tl -silent -duc | wc -l)" -gt 1000

# Keep a small offline set for fast sandbox scans in the default example command.
RUN cp /home/pentester/.local/nuclei-templates/http/misconfiguration/http-missing-security-headers.yaml \
        /home/pentester/.local/nuclei-templates/http/exposures/configs/git-config.yaml \
        /home/pentester/.local/nuclei-templates/http/exposures/configs/debug-vars.yaml \
        /opt/gotiq/nuclei-templates/ \
    && test -s /opt/gotiq/nuclei-templates/http-missing-security-headers.yaml \
    && test -s /opt/gotiq/nuclei-templates/git-config.yaml \
    && test -s /opt/gotiq/nuclei-templates/debug-vars.yaml

# Seed the offline OSV vulnerability database (PyPI, ~40 MB) so package checks
# work without network. A seed package with known advisories makes the scan exit
# 1, which is expected; any other status fails the build.
RUN mkdir -p /tmp/osv-seed \
    && printf 'django==2.0.0\n' > /tmp/osv-seed/requirements.txt \
    && { osv-scanner scan source --offline-vulnerabilities --download-offline-databases \
        -r /tmp/osv-seed --format table >/dev/null 2>&1 || test $? -eq 1; } \
    && rm -rf /tmp/osv-seed \
    && test -n "$(find /home/pentester/.cache/osv-scalibr -type f | head -n 1)" \
    && chmod -R a+rX /home/pentester/.local /home/pentester/.cache

WORKDIR /workspace

CMD ["sleep", "infinity"]
