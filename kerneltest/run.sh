#!/usr/bin/env bash
# Boots the agent's container image on a given kernel in QEMU and checks that
# the agent starts and captures an HTTP request. See README.md in this directory.
#
# Usage: kerneltest/run.sh <agent-image> <kernel>
#   e.g. kerneltest/run.sh coroot-node-agent:test 5.4
#        kerneltest/run.sh coroot-node-agent:test ghcr.io/coroot/ci-kernels:4.18-el8
#
# <kernel> is a tag of ghcr.io/cilium/ci-kernels (upstream kernels) or a full reference of
# an image with the same layout: /boot/vmlinuz and, optionally, /lib/modules.
set -euo pipefail

if [ $# -ne 2 ]; then
    echo "usage: $0 <agent-image> <kernel>" >&2
    exit 2
fi
IMAGE=$1
KERNEL=$2
KERNELS_REPO=${KERNELS_REPO:-ghcr.io/cilium/ci-kernels}
HELPER_IMAGE=${HELPER_IMAGE:-alpine:3.20}
TIMEOUT=${TIMEOUT:-600}

host_arch=$(uname -m)
case "$host_arch" in
    x86_64) host_arch=amd64 ;;
    aarch64|arm64) host_arch=arm64 ;;
esac
ARCH=${ARCH:-$(docker image inspect --format '{{.Architecture}}' "$IMAGE" 2>/dev/null || echo "$host_arch")}
case "$ARCH" in
    amd64)
        qemu_bin=qemu-system-x86_64
        qemu_machine=""
        console=ttyS0
        ;;
    arm64)
        qemu_bin=qemu-system-aarch64
        qemu_machine="-M virt"
        console=ttyAMA0
        ;;
    *)
        echo "unsupported architecture: $ARCH" >&2
        exit 2
        ;;
esac

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir "$work/modules"
if [ -d "$KERNEL" ]; then
    echo ">> kernel dir $KERNEL ($ARCH)"
    cp "$KERNEL/boot/vmlinuz" "$work/vmlinuz"
    if [ -d "$KERNEL/lib/modules" ]; then
        cp -a "$KERNEL/lib/modules/." "$work/modules/"
    fi
else
    case "$KERNEL" in
        */*) kernel_image=$KERNEL ;;
        *) kernel_image=$KERNELS_REPO:$KERNEL ;;
    esac
    echo ">> kernel $kernel_image ($ARCH)"
    c=$(docker create --platform "linux/$ARCH" "$kernel_image" /none)
    docker cp "$c:/boot/vmlinuz" "$work/vmlinuz"
    # Distribution kernels need modules, the upstream builds have everything built in.
    docker cp "$c:/lib/modules/." "$work/modules" 2>/dev/null || true
    docker rm "$c" >/dev/null
fi

echo ">> initramfs from $IMAGE"
cp "$dir/init" "$work/init"
c=$(docker create --platform "linux/$ARCH" "$IMAGE")
# The archive is built in a container to keep root ownership and to cope with read-only directories of the image.
docker export "$c" | docker run --rm -i --platform "linux/$ARCH" -v "$work:/work" "$HELPER_IMAGE" sh -c '
    mkdir /rootfs && tar -x -C /rootfs && install -m 755 /work/init /rootfs/init &&
    apk add --no-cache -q busybox-static >/dev/null && install -D -m 755 /bin/busybox.static /rootfs/kerneltest/busybox &&
    mkdir -p /rootfs/lib/modules && cp -a /work/modules/. /rootfs/lib/modules/ &&
    cd /rootfs && find . | cpio -o -H newc 2>/dev/null | gzip -1 > /work/initramfs.gz'
docker rm "$c" >/dev/null

qemu_args="$qemu_machine -m 4G -smp 2 -nographic -no-reboot -kernel /work/vmlinuz -initrd /work/initramfs.gz"
have_qemu=0
command -v "$qemu_bin" >/dev/null && have_qemu=1
# QEMU in a container runs as root, so it only needs the device to exist.
if [ "$ARCH" = "$host_arch" ] && { [ -w /dev/kvm ] || { [ $have_qemu = 0 ] && [ -e /dev/kvm ]; }; }; then
    if [ "$ARCH" = "arm64" ]; then
        qemu_args="-M virt,gic-version=host -enable-kvm -cpu host ${qemu_args#-M virt }"
    else
        qemu_args="-enable-kvm -cpu host $qemu_args"
    fi
    kvm_device="--device /dev/kvm"
else
    echo ">> /dev/kvm is not available, falling back to emulation (slow)"
    if [ "$ARCH" = "arm64" ]; then
        qemu_args="-accel tcg,thread=multi -cpu cortex-a72 $qemu_args"
    else
        qemu_args="-cpu max $qemu_args"
    fi
    kvm_device=""
fi

echo ">> booting"
set +e
if [ $have_qemu = 1 ]; then
    # shellcheck disable=SC2086
    timeout "$TIMEOUT" "$qemu_bin" ${qemu_args//\/work/$work} -append "console=$console panic=-1 quiet" </dev/null >"$work/console.log" 2>&1
else
    # shellcheck disable=SC2086
    docker run --rm $kvm_device -v "$work:/work" "$HELPER_IMAGE" sh -c "
        apk add --no-cache -q $qemu_bin >/dev/null &&
        timeout $TIMEOUT $qemu_bin $qemu_args -append 'console=$console panic=-1 quiet'" </dev/null >"$work/console.log" 2>&1
fi
set -e

tr -d '\r' <"$work/console.log" | sed -n '/KERNELTEST kernel/,$p'
if grep -q "KERNELTEST PASS" "$work/console.log"; then
    exit 0
fi
if ! grep -q "KERNELTEST" "$work/console.log"; then
    echo ">> the VM produced no test output, console log follows"
    tr -d '\r' <"$work/console.log" | tail -n 50
fi
exit 1
