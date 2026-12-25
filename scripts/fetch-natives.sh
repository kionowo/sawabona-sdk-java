#!/usr/bin/env bash
# Stage the prebuilt proof kernel into the jar's resources.
#
#   scripts/fetch-natives.sh <release tag> <sha256 of SHA256SUMS> <output dir>
#
# Run by Maven in generate-resources (pom.xml passes the three values). For the
# five platforms the jar supports it downloads the kernel archive from the
# engine repository's GitHub release, checks it, and writes:
#
#   <output dir>/native/<os>-<arch>/<library>
#   <output dir>/META-INF/LICENSE      this repository's LICENSE
#   <output dir>/META-INF/NOTICE       this repository's NOTICE, then the kernel's
#
# The chain of trust: SHA256SUMS must hash to the value pinned in pom.xml, and
# every archive must hash to its line in SHA256SUMS. A release asset replaced
# after the pin was taken fails the build; so does a missing or extra line.
#
# Downloads are kept in target/ffi-dist/<tag>/ (re-checked on every run). Set
# SAWABONA_FFI_DIST to a directory that already holds the archives and
# SHA256SUMS to build without network; they are checked the same way.
set -euo pipefail

die() { echo "fetch-natives: $*" >&2; exit 1; }

[ $# -eq 3 ] || die "usage: $0 <release tag> <sha256 of SHA256SUMS> <output dir>"
tag=$1
sums_sha=$2
out=$3

version=${tag#sawabona-proof-ffi-v}
[ "$version" != "$tag" ] || die "tag $tag is not sawabona-proof-ffi-v<version>"
echo "$sums_sha" | grep -Eq '^[0-9a-f]{64}$' || die "the pinned SHA256SUMS digest is not 64 hex digits"

repo_root=$(cd "$(dirname "$0")/.." && pwd)
base_url="https://github.com/kionowo/sawabona/releases/download/$tag"
dist=${SAWABONA_FFI_DIST:-$repo_root/target/ffi-dist/$tag}
mkdir -p "$dist"

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

fetch() {
    local name=$1
    [ -s "$dist/$name" ] && return 0
    [ -z "${SAWABONA_FFI_DIST:-}" ] || die "$name is not in SAWABONA_FFI_DIST ($dist)"
    echo "fetch-natives: downloading $name"
    curl -fsSL --retry 4 --retry-delay 3 -o "$dist/$name.part" "$base_url/$name"
    mv "$dist/$name.part" "$dist/$name"
}

fetch SHA256SUMS
got=$(sha256 "$dist/SHA256SUMS")
[ "$got" = "$sums_sha" ] || die "SHA256SUMS of $tag hashes to $got, pom.xml pins $sums_sha"

# <os>-<arch> <rust target triple> <library file>
targets="linux-x86_64 x86_64-unknown-linux-gnu libsawabona_proof_ffi.so
linux-aarch64 aarch64-unknown-linux-gnu libsawabona_proof_ffi.so
macos-x86_64 x86_64-apple-darwin libsawabona_proof_ffi.dylib
macos-aarch64 aarch64-apple-darwin libsawabona_proof_ffi.dylib
windows-x86_64 x86_64-pc-windows-msvc sawabona_proof_ffi.dll"

work=$(mktemp -d "${TMPDIR:-/tmp}/sawabona-natives.XXXXXX")
trap 'rm -rf "$work"' EXIT

rm -rf "$out/native" "$out/META-INF"
mkdir -p "$out/native" "$out/META-INF"

kernel_notice=""
while read -r platform triple lib; do
    archive="sawabona-proof-ffi-$version-$triple.tar.gz"
    fetch "$archive"

    # Exactly one line names the archive (sha256sum writes "<hash>  <name>",
    # or "<hash> *<name>" in binary mode).
    want=$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' "$dist/SHA256SUMS")
    [ -n "$want" ] || die "SHA256SUMS has no line for $archive"
    [ "$(printf '%s\n' "$want" | wc -l | tr -d ' ')" = 1 ] || die "SHA256SUMS names $archive twice"
    got=$(sha256 "$dist/$archive")
    [ "$got" = "$want" ] || die "$archive hashes to $got, SHA256SUMS says $want"

    # Flat archive: include/, lib/, LICENSE, NOTICE. Refuse any entry that
    # would land outside the directory it is extracted into.
    if tar -tzf "$dist/$archive" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
        die "$archive has an entry outside its own directory"
    fi
    dir="$work/$platform"
    mkdir -p "$dir"
    tar -xzf "$dist/$archive" -C "$dir"
    [ -f "$dir/lib/$lib" ] || die "$archive has no lib/$lib"
    [ -f "$dir/NOTICE" ] || die "$archive has no NOTICE"
    [ -f "$dir/LICENSE" ] || die "$archive has no LICENSE"

    mkdir -p "$out/native/$platform"
    cp "$dir/lib/$lib" "$out/native/$platform/$lib"

    # One kernel, one notice and one licence: every archive carries the same
    # NOTICE and LICENSE. When that LICENSE is not byte for byte this
    # repository's, it travels beside it as META-INF/LICENSE.sawabona-proof-ffi.
    if [ -z "$kernel_notice" ]; then
        kernel_notice="$dir/NOTICE"
        kernel_license="$dir/LICENSE"
    else
        cmp -s "$kernel_notice" "$dir/NOTICE" || die "$archive carries a different NOTICE"
        cmp -s "$kernel_license" "$dir/LICENSE" || die "$archive carries a different LICENSE"
    fi
    echo "fetch-natives: $platform <- $archive ($got)"
done <<EOF
$targets
EOF

cp "$repo_root/LICENSE" "$out/META-INF/LICENSE"
if ! cmp -s "$kernel_license" "$repo_root/LICENSE"; then
    cp "$kernel_license" "$out/META-INF/LICENSE.sawabona-proof-ffi"
fi
{
    cat "$repo_root/NOTICE"
    printf '\n'
    printf '%s\n' "------------------------------------------------------------------------"
    printf '%s\n' "This jar carries the sawabona-proof kernel's C ABI, sawabona-proof-ffi"
    printf '%s\n' "$version, as native libraries under native/. Its NOTICE follows."
    printf '%s\n' "------------------------------------------------------------------------"
    printf '\n'
    cat "$kernel_notice"
} > "$out/META-INF/NOTICE"

echo "fetch-natives: staged sawabona-proof-ffi $version into $out"
