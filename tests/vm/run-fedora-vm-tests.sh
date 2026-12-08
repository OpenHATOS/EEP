#!/usr/bin/env bash
set -euo pipefail

# Host-side orchestrator for isolated Fedora Workstation 45 QEMU/KVM functional tests.
# Never modifies host nftables, systemd-resolved, or systemd services.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CACHE_DIR="${REPO_ROOT}/target/vm-cache"
DEFAULT_IMAGE_NAME="Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2"
FEDORA_IMAGE_PATH="${FEDORA_IMAGE_PATH:-${CACHE_DIR}/${DEFAULT_IMAGE_NAME}}"
FEDORA_IMAGE_URL="${FEDORA_IMAGE_URL:-https://download.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/${DEFAULT_IMAGE_NAME}}"
FEDORA_IMAGE_SHA256="${FEDORA_IMAGE_SHA256:-50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0}"
SSH_PORT="${EEP_VM_SSH_PORT:-2222}"
VM_MEMORY="${EEP_VM_MEMORY:-4096}"
VM_CPUS="${EEP_VM_CPUS:-2}"

mkdir -p "${CACHE_DIR}"

if [[ ! -f "${FEDORA_IMAGE_PATH}" ]]; then
    echo "Downloading official Fedora 45 image from ${FEDORA_IMAGE_URL}..."
    TMP_IMG="${FEDORA_IMAGE_PATH}.part"
    curl -fL "${FEDORA_IMAGE_URL}" -o "${TMP_IMG}"
    if [[ -n "${FEDORA_IMAGE_SHA256}" ]]; then
        echo "${FEDORA_IMAGE_SHA256}  ${TMP_IMG}" | sha256sum -c -
    fi
    mv "${TMP_IMG}" "${FEDORA_IMAGE_PATH}"
fi

echo "Building EEP binaries (eep-service, eep-cli, eep-gui)..."
CCACHE_DISABLE=1 cargo build --locked -p eep-service -p eep-cli -p eep-gui

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/eep-vm-XXXXXX")"
QEMU_PID=""

cleanup() {
    if [[ -n "${QEMU_PID}" ]] && kill -0 "${QEMU_PID}" 2>/dev/null; then
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
    fi
    rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# Generate ephemeral SSH keypair for this test run.
ssh-keygen -q -t ed25519 -N "" -f "${WORK_DIR}/id_ed25519"
PUB_KEY="$(cat "${WORK_DIR}/id_ed25519.pub")"

# Create ephemeral CoW overlay so the base image is never mutated.
qemu-img create -f qcow2 -F qcow2 -b "${FEDORA_IMAGE_PATH}" "${WORK_DIR}/overlay.qcow2" >/dev/null

# Build cloud-init seed ISO.
cat > "${WORK_DIR}/meta-data" <<EOF
instance-id: eep-fedora45-test
local-hostname: fedora45-eep-vm
EOF

cat > "${WORK_DIR}/user-data" <<EOF
#cloud-config
users:
  - name: eep
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - ${PUB_KEY}
runcmd:
  - mkdir -p /home/eep/Downloads
  - chown -R eep:eep /home/eep/Downloads
EOF

genisoimage -quiet -output "${WORK_DIR}/cidata.iso" -volid cidata -joliet -rock \
    "${WORK_DIR}/user-data" "${WORK_DIR}/meta-data"

echo "Booting ephemeral Fedora 45 QEMU/KVM VM (SSH on 127.0.0.1:${SSH_PORT})..."
qemu-system-x86_64 \
    -enable-kvm \
    -cpu host \
    -m "${VM_MEMORY}" \
    -smp "${VM_CPUS}" \
    -drive "file=${WORK_DIR}/overlay.qcow2,if=virtio,format=qcow2" \
    -drive "file=${WORK_DIR}/cidata.iso,if=virtio,media=cdrom,readonly=on" \
    -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
    -display none \
    -serial "file:${WORK_DIR}/console.log" &
QEMU_PID=$!

SSH_OPTS=(
    -i "${WORK_DIR}/id_ed25519"
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o ConnectTimeout=3
    -p "${SSH_PORT}"
)

echo "Waiting for VM SSH readiness..."
READY=0
for _ in $(seq 1 60); do
    if ssh "${SSH_OPTS[@]}" eep@127.0.0.1 true >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 2
done

if [[ "${READY}" -ne 1 ]]; then
    echo "ERROR: VM did not become reachable over SSH. Console log tail:" >&2
    tail -n 40 "${WORK_DIR}/console.log" >&2 || true
    exit 1
fi

echo "Deploying EEP binaries and test suite into VM..."
ssh "${SSH_OPTS[@]}" eep@127.0.0.1 "mkdir -p /tmp/eep-bins /home/eep/Documents /home/eep/Desktop"
scp -q -i "${WORK_DIR}/id_ed25519" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -P "${SSH_PORT}" \
    "${REPO_ROOT}/target/debug/eep-service" \
    "${REPO_ROOT}/target/debug/eep-cli" \
    "${REPO_ROOT}/target/debug/eep-gui" \
    "${REPO_ROOT}/deploy/fedora/eep-service.service" \
    "${REPO_ROOT}/deploy/fedora/eep-gui.desktop" \
    "${REPO_ROOT}/deploy/fedora/org.openhatos.eep.policy" \
    "${REPO_ROOT}/deploy/fedora/install.sh" \
    "${REPO_ROOT}/tests/vm/guest-functional-tests.sh" \
    eep@127.0.0.1:/tmp/eep-bins/

echo "Installing EEP inside VM and executing functional test suite..."
ssh "${SSH_OPTS[@]}" eep@127.0.0.1 "sudo bash /tmp/eep-bins/install.sh /tmp/eep-bins && bash /tmp/eep-bins/guest-functional-tests.sh"
