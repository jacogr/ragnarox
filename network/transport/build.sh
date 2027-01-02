#!/usr/bin/env bash
# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
# Build the Google QUICHE loopback adapter from the repository root.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
root="$PWD/build/network"
# The executable and verification library share the pinned Bazel package.
target=ragnarox
object=${1:-}
output=ragnarox
case $object in
    # Without a mode, build only the shared verification adapter.
    '')
        [[ $# == 0 ]] || exit 2
        target=librx_transport.so ;;
    # Never install the unsigned native trial over the default node.
    node-native-plain)
        [[ $# == 1 ]] || exit 2
        output=ragnarox-native-plain ;;
    # Build the default listener unless the caller selects a fixture.
    node)
        # Only the public fixture uses the signed node object.
        if [[ ${2:-} == public-tiny ]]; then object=node-public-tiny; fi ;;
    # Keep the offline boundary probe separate from the listener.
    boundary) output=boundary-probe ;;
    # The signing verifier also has its own installation path.
    sign) output=sign ;;
    # Reject misspelled modes before touching the shared workspace.
    *) echo "Unknown transport build mode $object" >&2; exit 2 ;;
esac
# Only legacy executable modes accept the public signing archive.
if (( $# > 1 )); then
    [[ $# == 2 && $2 == public-tiny ]] || exit 2
fi

# All modes share the pinned source tree and Bazel output. Hold the lock on
# this shell's open file description from checkout through final installation.
mkdir -p "$root"
exec 9>"$root/build.lock"
python3 -c 'import fcntl; fcntl.flock(9, fcntl.LOCK_EX)'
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
    cp "$root/../$object.o" quiche/rx/node.o
    # Select link inputs explicitly even when a previous build staged more files.
    if [[ $object == node-native-plain ]]; then
        libs='[]'
    # The default node and historical probes still use SQLite.
    else
        cp "$root/../storage/sqlite3.o" quiche/rx/
        libs='["rx/sqlite3.o"]'
        # Only the explicit public fixture links the signing providers.
        if [[ ${2:-} == public-tiny ]]; then
            cp "$root/../node-public/release/librx_node_public.a" quiche/rx/
            libs='["rx/sqlite3.o", "rx/librx_node_public.a"]'
        fi
    fi
    echo "RX_NODE_LIBS = $libs" >> quiche/BUILD.bazel
    cat "$src/node.bazel" >> quiche/BUILD.bazel
fi

# A waiting subshell retains the lock if the outer shell dies during the build.
# Close it in Bazel itself so the persistent server cannot keep it indefinitely.
(
    "$root/$bazel" 9>&- --nosystem_rc --nohome_rc --output_user_root="$root/cache" build \
        --jobs="${JOBS:-4}" --local_resources=memory=4096 --repository_cache="$root/repositories" --disk_cache="$root/objects" \
        --repo_env=BAZEL_USE_CPP_ONLY_TOOLCHAIN=1 --repo_env=CC="$(command -v "${CC:-clang}")" \
        --repo_env=CXX="$(command -v "${CXX:-clang++}")" --@com_google_googleurl//build_config:system_icu=0 \
        -c opt "${flags[@]}" "//quiche:$target"
    exit $?
)

# Keep all build-time adapter paths out of the runtime dependency list.
if [[ $target == ragnarox ]]; then
    image="bazel-bin/quiche/$target"
    # Inspect the linked dependencies with the host loader tools.
    if [[ $platform == darwin-* ]]; then
        otool -L "$image" | tee "$root/$output.deps.tmp"
    # Linux reports missing dependencies alongside resolved paths.
    else
        ldd "$image" | tee "$root/$output.deps.tmp"
    fi
    # Reject unresolved libraries and shared transport, TLS or SQLite objects.
    if grep -E 'not found|lib(rx_transport|ssl|crypto|sqlite3)[.]' "$root/$output.deps.tmp"; then exit 1; fi
    cp "$image" "$root/../$output.tmp"
    chmod u+w "$root/../$output.tmp"
    mv "$root/$output.deps.tmp" "$root/$output.deps"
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
