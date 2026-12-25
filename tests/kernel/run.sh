#!/usr/bin/env bash
# The first process of the container becomes systemd, for the units that some places need.
set -euo pipefail

if [ "$$" = 1 ]; then
  apt-get update -qq
  apt-get install -y -qq acl bindfs btrfs-progs e2fsprogs fsverity mergerfs systemd > /dev/null 2>&1
  exec /lib/systemd/systemd
fi
until systemctl is-system-running 2> /dev/null | grep -q 'running\|degraded'; do
  sleep 1
done
image=$(mktemp)
place=$(mktemp -d)
truncate -s 1G "$image"
mkfs.ext4 -q "$image"
mount -o loop,acl "$image" "$place"
trap 'umount -R "$place"; rm -rf "$image" "$place"' EXIT
chmod 755 "$place"
cargo test --locked --test kernel -- --directory "$place" "$@"
