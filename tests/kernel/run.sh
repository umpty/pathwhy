#!/usr/bin/env bash
set -euo pipefail

if ! command -v setfacl > /dev/null || ! command -v mkfs.ext4 > /dev/null; then
  apt-get update -qq
  apt-get install -y -qq acl e2fsprogs > /dev/null
fi
image=$(mktemp)
place=$(mktemp -d)
truncate -s 512M "$image"
mkfs.ext4 -q "$image"
mount -o loop,acl "$image" "$place"
trap 'umount -R "$place"; rm -rf "$image" "$place"' EXIT
chmod 755 "$place"
cargo test --locked --test kernel -- --directory "$place" "$@"
