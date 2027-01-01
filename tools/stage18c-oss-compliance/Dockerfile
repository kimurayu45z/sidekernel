FROM sidekernel-stage9-ko:trixie

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        acpica-tools \
        dmidecode \
        g++ \
        git \
        ca-certificates \
        qemu-system-x86 \
        mtools \
        dosfstools \
        busybox-static \
        cpio \
        gzip \
        libstdc++-14-dev \
        systemd-boot-efi \
        systemd-ukify \
        python3 \
    && rm -rf /var/lib/apt/lists/*

# Build VMAware (legitimate OSS VM/bare-metal environment detector) statically for Linux x86-64
# so it runs directly inside an isolated second-kernel initramfs with zero runtime deps.
RUN git clone --depth 1 https://github.com/kernelwernel/VMAware.git /opt/vmaware \
    && g++ -std=c++20 -O2 -static -I/opt/vmaware/src -I/opt/vmaware/src/cli \
        /opt/vmaware/src/cli/main.cpp \
        /opt/vmaware/src/cli/output.cpp \
        /opt/vmaware/src/cli/globals.cpp \
        /opt/vmaware/src/cli/sha256.cpp \
        /opt/vmaware/src/cli/wagner_fischer.cpp \
        -o /usr/local/bin/vmaware-static \
    && strip /usr/local/bin/vmaware-static \
    && /usr/local/bin/vmaware-static --version
