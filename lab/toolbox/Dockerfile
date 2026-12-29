# Offline analysis toolbox. The build downloads pinned files. Every run uses --network none (see tools/px_training/toolbox.py).
# Versions and hashes: versions.txt. CodeQL is absent because its terms exclude most proprietary code.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
ARG TARGETARCH
SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl unzip xz-utils bzip2 file binutils make g++ bison flex \
      python3 python3-venv openjdk-25-jdk-headless gdb-multiarch qemu-user \
      squashfs-tools e2fsprogs cpio lz4 lzop zstd p7zip-full device-tree-compiler
COPY versions.txt requirements.txt /opt/px/
RUN mkdir /opt/dl && cd /opt/dl \
  && while read -r arch sha url; do \
       case $arch in "$TARGETARCH"|any) curl -fsSLO --retry 3 "$url"; echo "$sha  ${url##*/}" | sha256sum -c - ;; esac; \
     done < <(grep -v '^#' /opt/px/versions.txt) \
  && unzip -q ghidra_*.zip -d /opt && mv /opt/ghidra_*_PUBLIC /opt/ghidra \
  && apt-get install -y --no-install-recommends ./radare2_*.deb \
  && tar -xJf shellcheck-*.tar.xz --strip-components=1 -C /usr/local/bin --wildcards '*/shellcheck' \
  && for name in checksec syft grype; do tar -xzf ${name}_*.tar.gz -C /usr/local/bin "$name"; done \
  && rm -rf /opt/dl /var/lib/apt/lists/*
# The release has no arm64 Linux decompiler, so build it from the bundled source.
RUN if [[ $TARGETARCH == arm64 ]]; then \
      cd /opt/ghidra/Ghidra/Features/Decompiler && make -j4 -C src/decompile/cpp ARCH_TYPE= ghidra_opt \
      && install -D -m 755 src/decompile/cpp/ghidra_opt os/linux_arm_64/decompile \
      && make -C src/decompile/cpp clean; \
    fi
RUN python3 -m venv /opt/venv \
  && /opt/venv/bin/pip install --no-cache-dir --require-hashes --only-binary :all: -r /opt/px/requirements.txt
# radare2-mcp 1.9.0 (MIT), an existing MCP server. It is built from its tagged commit, because no arm64 package exists.
COPY versions-mcp.txt /opt/px/
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config && mkdir /opt/dl && cd /opt/dl \
  && while read -r arch sha url; do \
       case $arch in "$TARGETARCH") curl -fsSLO --retry 3 "$url"; echo "$sha  ${url##*/}" | sha256sum -c - ;; esac; \
     done < <(grep -v '^#' /opt/px/versions-mcp.txt) \
  && curl -fsSL --retry 3 -o r2mcp.tgz https://codeload.github.com/radareorg/radare2-mcp/tar.gz/562c0cf23c42b65b3052f0b294d8778c20facbde \
  && echo "9fa4eeacb4e627f65223ed575890002910f49ef461260802b939c1c41048a2e7  r2mcp.tgz" | sha256sum -c - \
  && dpkg -i radare2-dev_*.deb && mkdir src && tar -xzf r2mcp.tgz -C src --strip-components=1 \
  && cd src && ./configure --prefix=/usr/local && make -C src all && install -m 755 src/r2mcp /usr/local/bin/r2mcp \
  && rm -rf /opt/dl /var/lib/apt/lists/*
ENV PATH=/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin GHIDRA_INSTALL_DIR=/opt/ghidra \
    HOME=/tmp/home XDG_CONFIG_HOME=/tmp/home/config XDG_CACHE_HOME=/tmp/home/cache \
    GRYPE_DB_AUTO_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false SYFT_CHECK_FOR_APP_UPDATE=false
USER 10001:10001
WORKDIR /tmp
