#!/bin/sh
# Build the bridge with the PTM waypoint fix, using a local OpenCSD checkout.
set -eu

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 OPENCSD_CHECKOUT OUTPUT" >&2
    exit 2
fi
case $(uname -s) in
    Linux) platform=linux ;;
    Darwin) platform=macos ;;
    *) echo 'OpenCSD source builds require Linux or macOS' >&2; exit 2 ;;
esac

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
build_dir=$(mktemp -d "${TMPDIR:-/tmp}/psp2-ptm.XXXXXX")
trap 'rm -rf -- "$build_dir"' EXIT
trap 'exit 1' HUP INT TERM

git -C "$1" archive --output="$build_dir/source.tar" HEAD
mkdir "$build_dir/opencsd"
tar -xf "$build_dir/source.tar" -C "$build_dir/opencsd"
git -C "$build_dir/opencsd" init -q
patch="$script_dir/opencsd-ptm-waypoint.patch"
if ! git -C "$build_dir/opencsd" apply --reverse --check "$patch" 2>/dev/null; then
    git -C "$build_dir/opencsd" apply "$patch"
fi

decoder="$build_dir/opencsd/decoder"
make -C "$decoder/build/$platform" -j "${JOBS:-4}" libs CC="${CC:-cc}" CXX="${CXX:-c++}"
"${CC:-cc}" -O2 -std=c11 -I "$decoder/include" -c "$script_dir/ptm_decode.c" -o "$build_dir/bridge.o"
"${CXX:-c++}" "$build_dir/bridge.o" "$decoder/lib/builddir/libopencsd_c_api.a" \
    "$decoder/lib/builddir/libopencsd.a" -pthread -o "$build_dir/ptm_decode"
install -m 755 "$build_dir/ptm_decode" "$2"
