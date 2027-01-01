#!/usr/bin/env bash
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
# Build the Google QUICHE loopback adapter from the repository root.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
root="$PWD/build/network"
target=librx_transport.so
# The executable and verification library share the pinned Bazel package.
if [[ ${1:-} == node || ${1:-} == boundary || ${1:-} == sign ]]; then
    target=ragnarox
fi
git submodule update --init --checkout vendor/quiche
pin=$(git rev-parse :vendor/quiche)
vendor="$PWD/vendor/quiche"

# Match Bazel release filenames and verify the host tool before executing it.
platform=$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)
platform=${platform/aarch64/arm64}
case $platform in
    darwin-arm64) sha=22ff65b05869f6160e5157b1b425a14a62085d71d8baef571f462b8fe5a703a3 ;;
    darwin-x86_64) sha=366842d097b7aaf8dba4fff2c3ae333e48b28a9d2b440981183aa4afd8a4bf9f ;;
    linux-arm64) sha=1f50df607751a56ace7775872ffb5dff4c15c25c11a2df30b7b0035ef53a9937 ;;
    linux-x86_64) sha=7ff2b6a675b59a791d007c526977d5262ade8fa52efc8e0d1ff9e18859909fc0 ;;
    *) echo "Unsupported QUICHE build host $platform" >&2; exit 2 ;;
esac
mkdir -p "$root"
cd "$root"
bazel=bazel-8.2.1-$platform

# Reuse the local download across rebuilds, checking its digest every time.
if [[ ! -f $bazel ]]; then
    curl -fsSL --retry 3 "https://releases.bazel.build/8.2.1/release/$bazel" -o "$bazel.tmp"
    mv "$bazel.tmp" "$bazel"
fi
echo "$sha  $bazel" | shasum -a 256 -c -
chmod +x "$bazel"

# Keep the upstream checkout pristine. Restage the pinned package on every
# build so the local target is appended exactly once, including after repins.
source_dir="source-$pin"
mkdir -p "$source_dir/quiche/rx"
git -C "$vendor" archive "$pin" | tar -xf - -C "$source_dir"
cd "$source_dir"
# On macOS select the Mach-O export rules and pass the active SDK to
# Bazel's C++ toolchain, including its host tools.
darwin=False
flags=()
if [[ $platform == darwin-* ]]; then
    darwin=True
    sdk=$(xcrun --show-sdk-path)
    flags+=(--macos_minimum_os="$(sw_vers -productVersion | cut -d. -f1-2)"
        --repo_env=BAZEL_COPTS="-isysroot:$sdk:-isystem:$sdk"
        --repo_env=BAZEL_CXXOPTS="-std=c++20:-isysroot:$sdk:-isystem:$sdk"
        --repo_env=BAZEL_LINKOPTS="-Wl,-syslibroot,$sdk")
fi
echo "RX_DARWIN = $darwin" >> quiche/BUILD.bazel
cat "$src/target.bazel" >> quiche/BUILD.bazel
cp "$src"/{adapter.cc,engine.inc,exports.map,clock_local.h} quiche/rx/

# Stage native objects only for the standalone executable.
if [[ $target == ragnarox ]]; then
    output=ragnarox
    object=node
    # A standalone verification image must never replace the node executable.
    if [[ $1 == sign ]]; then
        output=sign
        object=sign
    # Never install the offline boundary probe as the normal node.
    elif [[ $1 == boundary ]]; then
        output=boundary-probe
        object=boundary
    # Keep a public fixture object separate from the normal listener build.
    elif [[ ${2:-} == public-tiny ]]; then
        object=node-public-tiny
    fi
    cp "$root/../$object.o" quiche/rx/node.o
    cp "$root/../storage/sqlite3.o" quiche/rx/
    # Only the explicit Tiny fixture target includes signing code.
    if [[ ${2:-} == public-tiny ]]; then
        cp "$root/../node-public/release/librx_node_public.a" quiche/rx/
        echo 'RX_NODE_LIBS = ["rx/librx_node_public.a"]' >> quiche/BUILD.bazel
    # Regular builds must have no dependency on the signing archive.
    else
        echo 'RX_NODE_LIBS = []' >> quiche/BUILD.bazel
    fi
    cat "$src/node.bazel" >> quiche/BUILD.bazel
fi

"$root/$bazel" --nosystem_rc --nohome_rc --output_user_root="$root/cache" build \
    --jobs="${JOBS:-4}" --local_resources=memory=4096 --repository_cache="$root/repositories" --disk_cache="$root/objects" \
    --repo_env=BAZEL_USE_CPP_ONLY_TOOLCHAIN=1 --repo_env=CC="$(command -v "${CC:-clang}")" \
    --repo_env=CXX="$(command -v "${CXX:-clang++}")" --@com_google_googleurl//build_config:system_icu=0 \
    -c opt "${flags[@]}" "//quiche:$target"

# Keep all build-time adapter paths out of the runtime dependency list.
if [[ $target == ragnarox ]]; then
    image="bazel-bin/quiche/$target"
    # Inspect the linked dependencies with the host loader tools.
    if [[ $platform == darwin-* ]]; then
        otool -L "$image" | tee "$root/$target.deps"
    # Linux reports missing dependencies alongside resolved paths.
    else
        ldd "$image" | tee "$root/$target.deps"
    fi
    # Reject unresolved libraries and shared transport, TLS or SQLite objects.
    if grep -E 'not found|lib(rx_transport|ssl|crypto|sqlite3)[.]' "$root/$target.deps"; then exit 1; fi
    cp "$image" "$root/../$output.tmp"
    chmod u+w "$root/../$output.tmp"
    mv "$root/../$output.tmp" "$root/../$output"
    exit 0
fi

# Check a private copy before replacing the image used by existing callers.
lib=librx_transport.so
cp "bazel-bin/quiche/$lib" "$root/$lib.tmp"
cd "$root"
# macOS bridges follow the embedded install name. Give it the final absolute
# path before signing so a bridge cannot silently load another build.
if [[ $platform == darwin-* ]]; then
    install_name_tool -id "$root/$lib" "$lib.tmp"
    codesign -fs - "$lib.tmp"
    otool -L "$lib.tmp" | tee "$lib.deps"
    nm -gU "$lib.tmp" > "$lib.symbols"
else
    # Inspect the ELF dependencies and the dynamically visible symbols.
    ldd "$lib.tmp" | tee "$lib.deps"
    nm -D --defined-only "$lib.tmp" > "$lib.symbols"
fi
# QUICHE brings its own BoringSSL. Reject missing or external TLS libraries.
if grep -E 'not found|lib(ssl|crypto)[.]' "$lib.deps"; then exit 1; fi
# Require the complete pull ABI and the sampler's bounded wait hooks.
for symbol in net_bind net_call net_shutdown arm idle; do
    grep -E " _?rx_$symbol$" "$lib.symbols"
done
mv "$lib.tmp" "$lib"
shasum -a 256 "$lib" | tee "$lib.sha256"
