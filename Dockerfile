# Go tools are built from pinned versions; a failed build fails the image.
FROM golang:1.26-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0 AS gotools
RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev \
    && rm -rf /var/lib/apt/lists/*
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0 \
    && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1 \
    && go install github.com/tomnomnom/assetfinder@v0.1.1

# The base image is pinned, but Kali is a rolling release: apt packages below
# are whatever its repositories serve on build day.
FROM kalilinux/kali-rolling:latest@sha256:cfd1eff8ffa42665ba7f0d3aa34669f9d9e76cecddc8b01ab0c1117c8f6c6a30

LABEL maintainer="mpgamer75" \
      description="Security Scanner - authorized security assessment" \
      version="2.5.1"

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl dirb dnsutils enum4linux gobuster gpg jq libcap2-bin libpcap0.8 \
    masscan netcat-traditional nikto nmap openssl procps python3 python3-pip \
    smbclient sslscan whatweb whois \
    && rm -rf /var/lib/apt/lists/*
RUN pip3 install --no-cache-dir --break-system-packages wafw00f==2.4.2

COPY --from=gotools /go/bin/ /usr/local/bin/
COPY security html_generator.py /usr/local/bin/
COPY lib/ /usr/local/bin/lib/
COPY report/ /usr/local/bin/report/

# Run unprivileged: only nmap and masscan get the raw-socket capability. Kali's
# /usr/bin/nmap is a wrapper; the real binary ships with more capabilities than
# we grant the container, which would keep it from starting.
RUN chmod 755 /usr/local/bin/security \
    && setcap cap_net_raw+eip /usr/lib/nmap/nmap \
    && setcap cap_net_raw+eip /usr/bin/masscan \
    && mkdir -p /usr/share/wordlists \
    && ln -sfn /usr/share/dirb/wordlists /usr/share/wordlists/dirb \
    && useradd -m -s /bin/bash scanner \
    && install -d -o scanner -g scanner /scanner/output
ENV NMAP_PRIVILEGED=1

USER scanner
# Nuclei finds nothing without templates. Fetch a pinned archive: its own updater
# reports success even when the download fails.
RUN curl -fsSL -o /tmp/templates.tgz https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/tags/v10.5.4 \
    && echo "403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2  /tmp/templates.tgz" | sha256sum --check \
    && mkdir "$HOME/nuclei-templates" \
    && tar -xzf /tmp/templates.tgz -C "$HOME/nuclei-templates" --strip-components=1 \
    && rm /tmp/templates.tgz
WORKDIR /scanner/output
VOLUME ["/scanner/output"]

ENTRYPOINT ["/usr/local/bin/security"]
CMD ["--help"]
