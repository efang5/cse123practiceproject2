#!/bin/bash
set -euo pipefail

module_package_url() {
    local release="$1" build="$2" architecture="$3"
    if [[ "$architecture" != x86_64 || ! "$release" =~ ^6\.8\.0-[0-9]+-azure$ ||
          ! "$build" =~ ^#[0-9]+~22\.04\.[0-9]+-Ubuntu([[:space:]]|$) ]]; then
        return 1
    fi
    local revision="${build%% *}"
    revision="${revision#\#}"
    revision="${revision%-Ubuntu}"
    local version="${release%-azure}.${revision}"
    printf '%s\n' "https://archive.ubuntu.com/ubuntu/pool/main/l/linux-azure-6.8/linux-modules-${release}_${version}_amd64.deb"
}

main() {
    local release
    release="$(uname -r)"
    if modinfo -k "$release" openvswitch >/dev/null 2>&1; then
        return 0
    fi
    if [[ "${CODESPACES:-false}" != true && "${CSE123_FETCH_KERNEL_MODULES:-0}" != 1 ]]; then
        return 0
    fi

    local url temporary package source
    url="$(module_package_url "$release" "$(uname -v)" "$(uname -m)")"
    temporary="$(mktemp -d /tmp/cse123-kernel-modules.XXXXXX)"
    # Keep cleanup in a subshell so its trap cannot affect the caller.
    (
        trap 'rm -rf "$temporary"' EXIT
        curl -fL --retry 3 --connect-timeout 20 --max-time 300 "$url" -o "$temporary/modules.deb"
        package="$(dpkg-deb -f "$temporary/modules.deb" Package)"
        test "$package" = "linux-modules-$release"
        test "$(dpkg-deb -f "$temporary/modules.deb" Architecture)" = amd64
        dpkg-deb -x "$temporary/modules.deb" "$temporary/extracted"
        source="$temporary/extracted/lib/modules/$release"
        test -f "$source/kernel/net/openvswitch/openvswitch.ko"
        mkdir -p "/lib/modules/$release"
        cp -a "$source/." "/lib/modules/$release/"
        depmod -a "$release"
        modprobe -v openvswitch
    )
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
