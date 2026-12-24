# Gotiq sandbox image. Build with `gotiq sandbox build` or let the first
# sandboxed run build it. Tools are used only inside the throwaway container.
FROM kalilinux/kali-rolling:latest

# Raise this together with IMAGE_VERSION in sandbox.py when users must rebuild.
LABEL co.gotiq.sandbox.version="2"

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget git jq ripgrep less procps file xxd \
    python3 python3-pip python3-venv \
    dnsutils netcat-openbsd iproute2 iputils-ping whois \
    nmap sqlmap ffuf nuclei subfinder naabu whatweb wafw00f \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash pentester

USER pentester

# Sandbox commands cannot download anything during a scan, so the templates ship
# with the image. Rebuild with `gotiq sandbox build` to refresh them.
RUN nuclei -update-templates -silent && test "$(nuclei -tl -silent -duc | wc -l)" -gt 1000

WORKDIR /workspace

CMD ["sleep", "infinity"]
