#!/usr/bin/env bash
#
# Fetch the unmodified lwIP 2.2.1 source tree (STABLE-2_2_1_RELEASE) from
# Savannah and extract it into ./harness/lwip-2.2.1/.
#
# The harness Makefile compiles the vulnerable src/apps/smtp/smtp.c
# straight out of this tree -- no patches, no #ifdef escapes.
#
# Usage:
#   ./setup.sh
#
# Re-running is safe: the script skips download/extract if the tree is
# already in place.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
HARNESS_DIR="$HERE/harness"
LWIP_DIR="$HARNESS_DIR/lwip-2.2.1"

URL="https://download.savannah.nongnu.org/releases/lwip/lwip-2.2.1.zip"
SHA256="7b622662dba2383d71f874f2e494b54ae948531559c17acbe75797966d646878"
ARCHIVE="$HARNESS_DIR/lwip-2.2.1.zip"

if [[ -d "$LWIP_DIR/src/apps/smtp" ]]; then
    echo "[setup] $LWIP_DIR already populated; nothing to do."
    exit 0
fi

mkdir -p "$HARNESS_DIR"

if [[ ! -f "$ARCHIVE" ]]; then
    echo "[setup] downloading $URL"
    if command -v curl >/dev/null 2>&1; then
        curl -fL --retry 3 -o "$ARCHIVE" "$URL"
    elif command -v wget >/dev/null 2>&1; then
        wget -O "$ARCHIVE" "$URL"
    else
        echo "[setup] need curl or wget" >&2
        exit 1
    fi
fi

echo "[setup] verifying sha256"
echo "${SHA256}  ${ARCHIVE}" | sha256sum -c -

echo "[setup] extracting into $HARNESS_DIR"
( cd "$HARNESS_DIR" && unzip -q lwip-2.2.1.zip )

if [[ ! -f "$LWIP_DIR/src/apps/smtp/smtp.c" ]]; then
    echo "[setup] extraction failed: $LWIP_DIR/src/apps/smtp/smtp.c missing" >&2
    exit 1
fi

# The Savannah zip ships with CRLF line endings. Normalize to LF so that
# (a) the upstream patch under ./patch/ applies cleanly, and (b) the gcc
# preprocessor / compiler is happy on Linux. Touch only the .c / .h files
# we actually build; leave docs, makefiles, and Windows project files alone.
echo "[setup] normalizing CRLF -> LF in $LWIP_DIR/src/"
find "$LWIP_DIR/src" -type f \( -name '*.c' -o -name '*.h' \) -print0 \
    | xargs -0 sed -i 's/\r$//'

echo "[setup] done. lwIP 2.2.1 source at: $LWIP_DIR"
echo "[setup] next: cd harness && make"
