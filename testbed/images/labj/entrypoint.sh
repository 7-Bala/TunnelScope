#!/bin/bash
set -e
[ -n "${ROUTE_CIDR:-}" ] && ip route replace "$ROUTE_CIDR" via "$ROUTE_GW" || true
mkdir -p /run/sshd
exec sleep infinity
