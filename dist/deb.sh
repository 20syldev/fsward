#!/bin/sh
# Builds the Debian package from a built daemon and kernel program.
#
#   dist/deb.sh VERSION DAEMON KERNEL_PROGRAM [OUTPUT_DIR]
#
# The package installs under /usr, not /usr/local, so its service file is the one of the archive
# with other paths, and its options come from /etc/default/fsward. The staging directory is a new
# one under $TMPDIR, left for the caller to discard.

set -eu
umask 022

[ $# -ge 3 ] || { echo "usage: $0 VERSION DAEMON KERNEL_PROGRAM [OUTPUT_DIR]" >&2; exit 2; }
version=$1
daemon=$2
kernel=$3
out=${4:-.}

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
pkg=$(mktemp -d)/fsward
deb="fsward_${version}_amd64.deb"

# Same timestamps for the same commit
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct 2>/dev/null || echo 0)}
export SOURCE_DATE_EPOCH

install -D -m 755 "$daemon" "$pkg/usr/bin/fsward"
install -D -m 644 "$kernel" "$pkg/usr/lib/fsward/fsward-ebpf"

# The service file: new paths, and the options added by the administrator after the command
unit=$pkg/usr/lib/systemd/system/fsward.service
mkdir -p "$(dirname "$unit")"
sed -e 's|^ExecStart=.*|EnvironmentFile=-/etc/default/fsward\nExecStart=/usr/bin/fsward run --object /usr/lib/fsward/fsward-ebpf $FSWARD_OPTS|' \
    -e 's|/usr/local/bin/|/usr/bin/|g' "$root/dist/fsward.service" > "$unit"
chmod 644 "$unit"
if grep -q '/usr/local' "$unit" || ! grep -q '^ExecStart=/usr/bin/fsward run ' "$unit"; then
    echo "$0: dist/fsward.service changed, the sed commands no longer fit it" >&2
    exit 1
fi

install -D -m 644 "$here/debian/default" "$pkg/etc/default/fsward"
install -D -m 644 "$root/README.md" "$pkg/usr/share/doc/fsward/README.md"
{
    echo "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
    echo "Upstream-Name: fsward"
    echo "Source: https://github.com/20syldev/fsward"
    echo
    echo "Files: *"
    sed -n 's/^Copyright (c) /Copyright: /p' "$root/LICENSE"
    echo "License: MIT"
    sed -n '3,$p' "$root/LICENSE" | sed -e 's/^$/./' -e 's/^/ /'
} > "$pkg/usr/share/doc/fsward/copyright"
chmod 644 "$pkg/usr/share/doc/fsward/copyright"
{
    echo "fsward ($version) unstable; urgency=medium"
    echo
    echo "  * Release $version: https://github.com/20syldev/fsward/releases/tag/$version"
    echo
    echo " -- Sylvain L. <git@sylvain.sh>  $(date -R -u -d "@$SOURCE_DATE_EPOCH")"
} | gzip -n -9 > "$pkg/usr/share/doc/fsward/changelog.gz"
chmod 644 "$pkg/usr/share/doc/fsward/changelog.gz"
install -D -m 644 "$here/debian/lintian" "$pkg/usr/share/lintian/overrides/fsward"

control=$pkg/DEBIAN
mkdir -p "$control"
size=$(du -sk --exclude=DEBIAN "$pkg" | cut -f1)
sed -e "s/@VERSION@/$version/" -e "s/@SIZE@/$size/" "$here/debian/control" > "$control/control"
echo /etc/default/fsward > "$control/conffiles"
for script in postinst prerm postrm; do
    install -m 755 "$here/debian/$script" "$control/$script"
done
chmod 644 "$control/control" "$control/conffiles"

mkdir -p "$out"
dpkg-deb --root-owner-group -Zxz --build "$pkg" "$out/$deb" > /dev/null
(cd "$out" && sha256sum "$deb" > "$deb.sha256")
echo "$out/$deb"
