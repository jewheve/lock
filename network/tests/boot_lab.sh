#!/bin/bash
# Build a disposable Debian guest. The runner never installs the network service or its units.
# Run from network/ on an ephemeral Ubuntu x86-64 builder, as an ordinary user.
set -euo pipefail
[[ $EUID != 0 && $(uname -m) == x86_64 ]]
sha256sum -c SHA256SUMS
work=$(mktemp -d)
root="$work/root"
sudo mmdebstrap --variant=minbase --keyring=/usr/share/keyrings/debian-archive-keyring.gpg \
  --include=systemd-sysv,dbus,udev,linux-image-amd64,initramfs-tools,iproute2,nftables,tcpdump,python3,openssh-client,passwd,ca-certificates,bubblewrap,libseccomp2 \
  trixie "$root" https://deb.debian.org/debian
sudo make DESTDIR="$root" install
sudo install -d -m 0700 "$root/root/test2"
sudo install -m 0600 tests/boot_guest.py examples/forward.nft examples/network-manager.conf "$root/root/test2/"
# A second copy of the namespace lab runs inside the NIC-free guest. No
# capture program or additional test files are installed on the builder.
lab="$root/root/test2/netlab"
sudo install -d -m 0700 "$lab/tests"
sudo install -m 0600 nf.py policy.py runtime.py engine.nft policy.nft "$lab/"
sudo install -m 0600 tests/{traffic_lab,netns_lab,packet_evidence}.py "$lab/tests/"
sudo install -D -m 0755 tests/udp_job.py "$root/usr/local/lib/jail-lab/udp_job.py"
sudo tee "$root/etc/systemd/system/jail-test2.service" >/dev/null <<'UNIT'
[Unit]
Description=Test 2 in a disposable guest
ConditionKernelCommandLine=jail.test2=1
After=jail-network-boot.service systemd-networkd.service
FailureAction=poweroff
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IBSu /root/test2/boot_guest.py
WorkingDirectory=/root/test2
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
TimeoutStartSec=360
[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl --root="$root" enable jail-test2.service
sudo systemctl --root="$root" mask serial-getty@ttyS0.service systemd-networkd-wait-online.service
sudo chroot "$root" useradd --create-home --uid 1200 --user-group labuser
sudo cp -L "$root"/boot/vmlinuz-* "$work/linux"
sudo cp -L "$root"/boot/initrd.img-* "$work/initrd"
truncate -s 4G "$work/disk"
sudo mkfs.ext4 -q -F -d "$root" "$work/disk"
sudo chown "$(id -u):$(id -g)" "$work"/{disk,linux,initrd}
# Never expose a NIC, a host share, credentials or a privileged QEMU process.
timeout 900 qemu-system-x86_64 -no-user-config -nodefaults -accel tcg -cpu max \
  -m 1536 -smp 2 -display none -serial stdio -nic none -device virtio-rng-pci \
  -smbios type=1,product=jail-test-2 -kernel "$work/linux" -initrd "$work/initrd" \
  -drive "file=$work/disk,format=raw,if=virtio" \
  -append 'root=/dev/vda rw console=ttyS0 quiet panic=-1 jail.test2=1' | tee "$work/serial"
grep -q '^PASS matrix pcap matched 12 UDP markers, zero kernel drops' "$work/serial"
grep -q '^PASS expiry pcap matched 3 TCP markers, zero kernel drops' "$work/serial"
grep -q '^PASS signed-tcp pcap matched 2 TCP markers, zero kernel drops' "$work/serial"
grep -q '^PASS signed pcap matched 5 UDP markers, zero kernel drops' "$work/serial"
grep -q '^PASS Test 2 completed all guest boots' "$work/serial"
