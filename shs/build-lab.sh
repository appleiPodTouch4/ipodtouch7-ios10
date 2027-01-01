#!/bin/sh
# Run from any working directory. Only --from-sources mounts disk images.
set -eu
CDPATH='' cd -P "$(dirname "$0")"
export PYTHON="${PYTHON:-python3}"
if [ "$#" = 0 ]; then
    make verify
elif [ "$#" = 1 ] && [ "$1" = --from-sources ]; then
    if [ -e port/system-lab-01 ] || [ -L port/system-lab-01 ] || [ -e dist ]; then
        echo '已有系统卷目录或输出目录，拒绝从头创建。请直接运行 ./build-lab.sh' >&2
        exit 1
    fi
    make collect
    make profiles
    make system-lab
    shift
fi
exec "$PYTHON" tools/package_lab.py "$@"
