FROM ubuntu:20.04 AS linux
ENV DEBIAN_FRONTEND=noninteractive
RUN apt update && \
        apt install -y openvswitch-switch mininet iproute2 arping netcat \
                curl inetutils-ping inetutils-traceroute \
                build-essential gdb git nano python2 python2-dev python-is-python2 curl screen sudo tzdata && \
        curl -O https://bootstrap.pypa.io/pip/2.7/get-pip.py && python2 get-pip.py && rm get-pip.py && \
        pip2 install typing==3.10.0.0 && \
        pip2 install Twisted==17.9.0
RUN apt install -y python3 python3-pip && \
        pip3 install -U pip && \
        pip3 install -U cryptography && \
        pip3 install mininet pexpect scapy==2.5.0
RUN pip2 install mininet ltprotocol==0.2.1
VOLUME /project-base
WORKDIR /project-base
COPY project-base /project-base

RUN rm -rf pox && mkdir pox && \
        curl -fsSL https://codeload.github.com/noxrepo/pox/tar.gz/c6f25fcf5f36689818ebf24ce43d2e943fc0cdbb | \
        tar -xz -C pox --strip-components=1

# Codespaces doesn't expose the host's kernel modules; the Dev Container start
# hook downloads the matching Open vSwitch module there, then runs boot.sh.
COPY docker/ensure-kernel-modules.sh /usr/local/bin/cse123-ensure-kernel-modules
RUN chmod +x /usr/local/bin/cse123-ensure-kernel-modules
CMD /project-base/boot.sh && bash

FROM --platform=linux/amd64 ubuntu:20.04 AS wsl-build
ENV DEBIAN_FRONTEND=noninteractive
RUN apt update && \
        apt install -y build-essential flex bison libssl-dev libelf-dev git dwarves bc python3
RUN git clone --depth 1 https://github.com/microsoft/WSL2-Linux-Kernel.git --branch linux-msft-wsl-5.15.y --single-branch /wsl-kernel
COPY windows-configs/.config /wsl-kernel/.config
RUN yes "" | make -C /wsl-kernel -j $(expr $(nproc) - 1) modules

FROM linux AS windows
COPY --from=wsl-build /wsl-kernel /wsl-kernel
VOLUME /project-base
WORKDIR /project-base
RUN make -C /wsl-kernel modules_install
CMD /project-base/boot.sh && bash
