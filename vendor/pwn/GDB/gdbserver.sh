#!/bin/bash
# gdbserver 17.1 portable launcher
D="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export LD_LIBRARY_PATH="$D/rootfs/usr/lib/x86_64-linux-gnu:$D/rootfs/lib/x86_64-linux-gnu:$LD_LIBRARY_PATH"
exec "$D/rootfs/usr/bin/gdbserver" "$@"
