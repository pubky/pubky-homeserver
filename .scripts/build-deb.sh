#!/bin/bash
# -------------------------------------------------------------------------------------------------
# Packs the Linux binaries into Debian packages. Run it after build-artifacts.sh, on a machine that
# has `dpkg-deb` (any Debian or Ubuntu). The packages land next to the archives they are made from:
#
# target/github-release/
# ├── pubky-homeserver_0.5.0_amd64.deb
# ├── pubky-homeserver_0.5.0_arm64.deb
# └── pubky-homeserver-postgres_0.5.0_all.deb
#
# What the packages do is in packaging/deb; how to use them is in docs/INSTALL.md.
# -------------------------------------------------------------------------------------------------

set -euo pipefail

cd "$(dirname "$0")/.."

RELEASE_DIR=target/github-release
VERSION=$(cargo pkgid -p pubky-homeserver | awk -F# '{print $NF}')
# Debian sorts "1.0.0~rc.1" before "1.0.0", but "1.0.0-rc.1" after it.
DEB_VERSION=${VERSION/-/\~}

# Shared by the maintainer scripts, which cannot source a file of their own package.
HAS_FOREIGN_UNIT=$(<packaging/deb/has_foreign_unit.sh)

WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT

# Adds the control files and the license to a package's tree and packs it.
pack() {
    local PACKAGE=$1 ARCH=$2 ROOT=$3
    local SOURCE=packaging/deb/$PACKAGE SCRIPT CONTENT

    install -Dm644 LICENSE "$ROOT/usr/share/doc/$PACKAGE/copyright"
    mkdir "$ROOT/DEBIAN"
    sed -e "s/@VERSION@/$DEB_VERSION/" -e "s/@ARCH@/$ARCH/" "$SOURCE/control" > "$ROOT/DEBIAN/control"
    for SCRIPT in postinst prerm postrm; do
        if [ -f "$SOURCE/$SCRIPT" ]; then
            CONTENT=$(<"$SOURCE/$SCRIPT")
            printf '%s\n' "${CONTENT/@HAS_FOREIGN_UNIT@/"$HAS_FOREIGN_UNIT"}" > "$ROOT/DEBIAN/$SCRIPT"
            chmod 755 "$ROOT/DEBIAN/$SCRIPT"
        fi
    done
    # xz, because Debian 11's dpkg cannot read Ubuntu's default, zstd.
    dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$RELEASE_DIR/${PACKAGE}_${VERSION}_$ARCH.deb"
}

for ARCH in amd64 arm64; do
    ARCHIVE=pubky-homeserver-v$VERSION-linux-$ARCH
    ROOT=$WORK_DIR/homeserver-$ARCH
    tar -xzf "$RELEASE_DIR/$ARCHIVE.tar.gz" -C "$WORK_DIR"
    install -Dm755 -t "$ROOT/usr/bin" "$WORK_DIR/$ARCHIVE/pubky-homeserver" "$WORK_DIR/$ARCHIVE/homeservercli"
    install -Dm644 -t "$ROOT/usr/lib/systemd/system" packaging/deb/pubky-homeserver/pubky-homeserver.service
    pack pubky-homeserver "$ARCH" "$ROOT"
done

mkdir "$WORK_DIR/postgres"
pack pubky-homeserver-postgres all "$WORK_DIR/postgres"
