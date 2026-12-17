#!/usr/bin/env bash
set -euo pipefail

# Reproducibly builds Cask's statically linked musl `cask-init` PID-1 supervisor
# and downloads + strips the minimal Linux microVM kernel (virtio-blk, virtio-net,
# virtio-vsock, virtio-fs, virtio-mem, virtio-console, ext4).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CASK_WORKSPACE="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${1:-${CASK_WORKSPACE}/.cask-local/guest}"
KERNEL_RELEASE="${CASK_KERNEL_RELEASE:-ch-release-v7.2.8-20261125}"

ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64)
    MUSL_TARGET="x86_64-unknown-linux-musl"
    VMLINUX_ASSET="vmlinux-x86_64"
    BZIMAGE_ASSET="bzImage-x86_64"
    ;;
  aarch64)
    MUSL_TARGET="aarch64-unknown-linux-musl"
    VMLINUX_ASSET="Image-arm64"
    BZIMAGE_ASSET="Image-arm64.gz"
    ;;
  *)
    echo "Unsupported architecture: ${ARCH}" >&2
    exit 1
    ;;
esac

mkdir -p "${OUT_DIR}"

echo "[cask] Building statically linked ${MUSL_TARGET} cask-init..."
rustup target add "${MUSL_TARGET}" >/dev/null 2>&1 || true
cargo build \
  --manifest-path "${CASK_WORKSPACE}/Cargo.toml" \
  --release \
  -p cask-init \
  --target "${MUSL_TARGET}"
cp "${CASK_WORKSPACE}/target/${MUSL_TARGET}/release/cask-init" "${OUT_DIR}/cask-init"
chmod +x "${OUT_DIR}/cask-init"

if [ ! -f "${OUT_DIR}/vmlinux" ]; then
  echo "[cask] Fetching stripped Linux microVM kernel (${KERNEL_RELEASE})..."
  curl -fsSL -o "${OUT_DIR}/vmlinux.raw" \
    "https://github.com/cloud-hypervisor/linux/releases/download/${KERNEL_RELEASE}/${VMLINUX_ASSET}"
  if command -v strip >/dev/null 2>&1 && [ "${ARCH}" = "x86_64" ]; then
    strip --strip-all -o "${OUT_DIR}/vmlinux" "${OUT_DIR}/vmlinux.raw"
    rm -f "${OUT_DIR}/vmlinux.raw"
  else
    mv "${OUT_DIR}/vmlinux.raw" "${OUT_DIR}/vmlinux"
  fi
fi

if [ ! -f "${OUT_DIR}/bzImage" ]; then
  curl -fsSL -o "${OUT_DIR}/bzImage" \
    "https://github.com/cloud-hypervisor/linux/releases/download/${KERNEL_RELEASE}/${BZIMAGE_ASSET}"
fi

echo "[cask] Guest assets ready in ${OUT_DIR}:"
ls -lh "${OUT_DIR}/cask-init" "${OUT_DIR}/vmlinux" "${OUT_DIR}/bzImage"
