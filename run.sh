#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

HOST_TARGET="$(rustc -vV | awk '/^host:/ {print $2}')"

echo "==> Running host verification & invariant tests for kernel_model + shared + posix_sandbox ($HOST_TARGET)..."
cargo test -p kernel_model -p shared -p posix_sandbox --target "$HOST_TARGET"

if command -v cargo-kani >/dev/null 2>&1; then
    echo "==> Running Kani bounded model checking proofs for kernel_model..."
    CARGO_BUILD_TARGET="$HOST_TARGET" cargo kani -p kernel_model
else
    echo "==> Skipping Kani proofs (install via: cargo install --locked kani-verifier && cargo kani setup)"
fi

OBJCOPY=""
for candidate in objcopy llvm-objcopy rust-objcopy x86_64-elf-objcopy; do
    if command -v "$candidate" >/dev/null 2>&1; then
        OBJCOPY="$candidate"
        break
    fi
done
if [ -z "$OBJCOPY" ]; then
    # Fallback to rustup's bundled llvm-objcopy if llvm-tools is installed
    SYSROOT="$(rustc --print sysroot)"
    BUNDLED="$(find "$SYSROOT" -name llvm-objcopy 2>/dev/null | head -n 1 || true)"
    if [ -n "$BUNDLED" ]; then
        OBJCOPY="$BUNDLED"
    else
        echo "ERROR: objcopy/llvm-objcopy not found (on macOS: brew install llvm or rustup component add llvm-tools)" >&2
        exit 1
    fi
fi

GUEST_BUILD=(--release --target x86_64-unknown-none --target-dir "$ROOT/target")

USER_RUSTFLAGS="-C relocation-model=static -C link-arg=-T$ROOT/user/linker.ld"
KERNEL_RUSTFLAGS="-C relocation-model=static -C link-arg=-T$ROOT/kernel/linker.ld"

echo "==> Building Ring 3 services (nic_driver, conntrack, posix_sandbox, fault_probe)..."
RUSTFLAGS="$USER_RUSTFLAGS" cargo build "${GUEST_BUILD[@]}" -p nic_driver -p conntrack -p posix_sandbox -p fault_probe

echo "==> Building hardened Ring 0 microkernel..."
RUSTFLAGS="$KERNEL_RUSTFLAGS" cargo build "${GUEST_BUILD[@]}" -p kernel

"$OBJCOPY" -O elf32-i386 target/x86_64-unknown-none/release/kernel target/ferrule-kernel.elf

echo "==> Booting Ferrule in QEMU (SMP 2-core q35 + Intel VT-d IOMMU + KPTI + virtio-net)..."
set +e
qemu-system-x86_64 \
    -machine q35,kernel-irqchip=split \
    -smp 2 \
    -cpu max \
    -device intel-iommu,aw-bits=39 \
    -kernel target/ferrule-kernel.elf \
    -m 128M \
    -nographic \
    -no-reboot \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -netdev user,id=net0 \
    -device virtio-net-pci,netdev=net0,disable-legacy=on,iommu_platform=on
QEMU_STATUS=$?
set -e

if [ "$QEMU_STATUS" -eq 33 ]; then
    echo "==> QEMU exited cleanly (guest exit_code=0x10)."
    exit 0
else
    echo "==> QEMU exited with status $QEMU_STATUS"
    if [ "$QEMU_STATUS" -eq 0 ]; then
        exit 1 # A reboot or shutdown without the guest success code is a failed boot.
    fi
    exit "$QEMU_STATUS"
fi
