#!/usr/bin/env bash
# Downloads Linux kernel .deb/.rpm packages and unpacks them into <out-dir>/boot/vmlinuz
# and <out-dir>/lib/modules/<release> for kerneltest/run.sh.
#
# Usage: kerneltest/extract-kernel.sh <out-dir> <pkg-url>...
set -euo pipefail

if [ $# -lt 2 ]; then
    echo "usage: $0 <out-dir> <pkg-url>..." >&2
    exit 2
fi
OUT=$1
shift
HELPER_IMAGE=${HELPER_IMAGE:-alpine:3.20}

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

docker run --rm -v "$OUT:/out" "$HELPER_IMAGE" sh -s -- "$@" <<'EOF'
set -eu
apk add --no-cache -q curl dpkg rpm cpio xz zstd kmod >/dev/null

mkdir -p /pkg /root.x /out/boot /out/lib/modules
for url in "$@"; do
    file=/pkg/$(basename "$url")
    echo ">> $url"
    curl -fsSL --retry 5 --retry-delay 10 --retry-all-errors -o "$file" "$url"
    case "$file" in
        *.rpm) (cd /root.x && rpm2cpio "$file" | cpio -idm --quiet) ;;
        *.deb) dpkg-deb -x "$file" /root.x ;;
        *) echo "unsupported package: $file" >&2; exit 1 ;;
    esac
done

modules=$(find /root.x/lib/modules /root.x/usr/lib/modules -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -n 1)
[ -n "$modules" ] || { echo "no modules directory in the packages" >&2; exit 1; }
release=$(basename "$modules")

vmlinuz=$(find /root.x/boot "$modules" -maxdepth 1 -name 'vmlinuz*' 2>/dev/null | head -n 1)
[ -n "$vmlinuz" ] || { echo "no kernel image in the packages" >&2; exit 1; }

# Unpack Linux EFI zboot (MZ..zimg, used by newer arm64 distro kernels) so QEMU -kernel can boot it without UEFI firmware.
magic=$(dd if="$vmlinuz" bs=1 skip=4 count=4 2>/dev/null || true)
if [ "$magic" = "zimg" ]; then
    off=$(hexdump -s 8 -n 4 -e '1/4 "%u"' "$vmlinuz")
    size=$(hexdump -s 12 -n 4 -e '1/4 "%u"' "$vmlinuz")
    comp=$(dd if="$vmlinuz" bs=1 skip=24 count=8 2>/dev/null | tr -d '\0')
    tail -c "+$((off + 1))" "$vmlinuz" | head -c "$size" > /pkg/zpayload
    case "$comp" in
        gzip) gzip -dc /pkg/zpayload > /out/boot/vmlinuz ;;
        zstd) zstd -dc /pkg/zpayload > /out/boot/vmlinuz ;;
        xz) xz -dc /pkg/zpayload > /out/boot/vmlinuz ;;
        *) echo "unsupported zboot compression: $comp" >&2; exit 1 ;;
    esac
else
    cp "$vmlinuz" /out/boot/vmlinuz
fi

cd "$modules"
rm -f vmlinuz System.map config symvers.gz
rm -rf build source vdso
if [ -d kernel/drivers ]; then
    find kernel/drivers -type f | grep -v -E '/(virtio|block/virtio|net/virtio|net/veth|net/dummy|net/bonding|net/vxlan|net/tun|net/macvlan|net/ipvlan|char/virtio|char/hw_random|scsi/virtio|block/loop|block/nbd|md)[^/]*(/|\.ko)' | xargs rm -f
fi
rm -rf kernel/sound kernel/drivers/gpu kernel/drivers/media

find . -name '*.ko.xz' -exec xz -d {} +
find . -name '*.ko.zst' -exec zstd -d -q --rm {} +
find . -name '*.ko.gz' -exec gzip -d {} +
find . -type d -empty -delete

rm -rf "/out/lib/modules/$release"
mv "$modules" "/out/lib/modules/$release"
depmod -b /out "$release"
echo "$release" > /out/boot/release
echo ">> extracted $release ($(find /out/lib/modules -name '*.ko' | wc -l) modules)"
EOF
