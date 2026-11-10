#!/bin/sh
# Runs on the Proxmox VE host as root. Creates ONE virtual machine for the DLP server from a Debian 12 cloud image.
# Written for Proxmox VE 8; NOT executed during development (no Proxmox host was available). Read it before running.
#
#   VMID=9100 IPCONFIG='ip=10.10.20.15/24,gw=10.10.20.1' SSH_KEYS=/root/dlp-admins.pub sh create-vm.sh
#
# The script refuses to touch an existing VM and changes nothing else on the host.
set -eu

VMID="${VMID:?Set VMID, for example 9100}"
IPCONFIG="${IPCONFIG:?Set IPCONFIG, for example ip=10.10.20.15/24,gw=10.10.20.1}"
SSH_KEYS="${SSH_KEYS:?Set SSH_KEYS to a file with the administrators public SSH keys}"
NAME="${NAME:-university-dlp}"
STORAGE="${STORAGE:-local-lvm}"
BRIDGE="${BRIDGE:-vmbr0}"
VLAN="${VLAN:-}"
CORES="${CORES:-4}"
MEMORY_MB="${MEMORY_MB:-8192}"
DISK_GB="${DISK_GB:-60}"
CI_USER="${CI_USER:-dlpadmin}"
IMAGE="${IMAGE:-/var/lib/vz/template/iso/debian-12-genericcloud-amd64.qcow2}"

command -v qm >/dev/null 2>&1 || { echo 'qm not found: run this on a Proxmox VE host' >&2; exit 1; }
[ -f "$IMAGE" ] || { echo "Cloud image not found: $IMAGE. Download it from cloud.debian.org and verify SHA512SUMS first." >&2; exit 1; }
[ -s "$SSH_KEYS" ] || { echo "No public keys in $SSH_KEYS" >&2; exit 1; }
if qm status "$VMID" >/dev/null 2>&1; then
    echo "VM $VMID already exists; refusing to change it" >&2
    exit 1
fi

net="virtio,bridge=$BRIDGE,firewall=1"
if [ -n "$VLAN" ]; then net="$net,tag=$VLAN"; fi

qm create "$VMID" --name "$NAME" --ostype l26 --machine q35 --cpu x86-64-v2-AES \
    --cores "$CORES" --memory "$MEMORY_MB" --balloon 0 \
    --scsihw virtio-scsi-single --net0 "$net" \
    --agent enabled=1 --serial0 socket --vga serial0 --onboot 1
qm set "$VMID" --scsi0 "$STORAGE:0,import-from=$IMAGE,discard=on,iothread=1"
qm set "$VMID" --ide2 "$STORAGE:cloudinit" --boot order=scsi0
qm set "$VMID" --ciuser "$CI_USER" --sshkeys "$SSH_KEYS" --ipconfig0 "$IPCONFIG" --ciupgrade 1
qm resize "$VMID" scsi0 "${DISK_GB}G"

echo "VM $VMID ($NAME) created: $CORES vCPU, $MEMORY_MB MiB, ${DISK_GB} GiB on $STORAGE."
echo "Review the VM firewall (deployment/proxmox/README.md), then: qm start $VMID"
