# Image of the space kind "vm": a compiler, kernel build tools and QEMU, so an owner can build a Linux kernel or a
# module and try it in a virtual machine on a provider's computer (docs/features/peer-spaces.md).
#
# The provider builds it once and names it in P2P_COMPOSE_SPACES_VM_IMAGE:
#   docker build -t p2p-space-vm:1 -f deploy/vm/Dockerfile deploy/vm
#
# SECURITY: the image holds no key and no setting. The broker starts it like any other space: an ordinary user, no
# capabilities, no network, no device (not even /dev/kvm), so QEMU has no more rights than the owner's own programs.
# Architecture: x86_64 only (vmrun starts qemu-system-x86_64).

# Pinned by digest (SLSA, NIST SP 800-161). Behind a company proxy, build with a copy that trusts its CA:
#   docker build --build-context docker.io/library/alpine:3.24@sha256:<digest>=docker-image://my-alpine ...
FROM docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
# qemu + 9P sharing, the kernel for the "builtin" machine, and what a kernel build needs. --no-scripts: the kernel's own
# start-up image is not wanted, this Dockerfile makes a smaller one.
# Exact versions (rule D3 of scripts/check-dockerfile-pins.py). Alpine keeps only the newest build of a version, so when a
# package is gone, take the current version from pkgs.alpinelinux.org together with the current base image.
RUN apk add --no-cache qemu-system-x86_64=11.0.5-r0 busybox-static=1.37.0-r35 kmod=34.2-r1 cpio=2.15-r0 build-base=0.5-r4 \
      linux-headers=7.0.0-r1 bc=1.08.2-r1 bison=3.8.2-r3 flex=2.6.4-r8 perl=5.42.3-r0 python3=3.14.11-r0 \
      bash=5.3.9-r1 diffutils=3.12-r0 findutils=4.10.0-r1 elfutils-dev=0.195-r0 openssl-dev=3.5.10-r0 \
      ncurses-dev=6.6_p20260516-r0 git=2.54.1-r0 gdb=16.3-r4 \
 && apk add --no-cache --no-scripts linux-virt=6.18.71-r0 linux-virt-dev=6.18.71-r0
COPY vm-init vmrun /tmp/
# The small first file system of the machine: busybox, vm-init, and the modules that mount the space's files.
RUN set -eu; k=$(ls /lib/modules); r=$(mktemp -d); mkdir -p "$r/bin" "$r/proc" "$r/sys" "$r/dev" "$r/modules" "$r/space" /usr/share/nexus-vm; \
    depmod "$k"; cp /bin/busybox.static "$r/bin/busybox"; install -m 0755 /tmp/vm-init "$r/init"; \
    for m in virtio_pci 9pnet_virtio 9p; do modprobe -S "$k" --show-depends "$m" | awk '$1=="insmod"{print $2}'; done \
      | awk '!seen[$0]++' | while read -r f; do n=$(basename "$f" .gz); case "$f" in *.gz) gunzip -c "$f" >"$r/modules/$n" ;; *) cp "$f" "$r/modules/$n" ;; esac; echo "$n" >>"$r/modules/order"; done; \
    (cd "$r" && find . | cpio -o -H newc 2>/dev/null | gzip -9) >/usr/share/nexus-vm/initrd.gz; \
    install -m 0644 /boot/vmlinuz-virt /usr/share/nexus-vm/vmlinuz; install -m 0755 /tmp/vmrun /usr/local/bin/vmrun; \
    rm -rf "$r" /tmp/vm-init /tmp/vmrun /boot/*
USER 1000:1000
WORKDIR /workspace
CMD ["/bin/sh"]
