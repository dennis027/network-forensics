#!/bin/sh
# tcpdump needs CAP_NET_RAW to open the interface, then drops to an unprivileged user (-Z).
set -eu
: "${SENSOR_INTERFACE:?set SENSOR_INTERFACE to the capture interface, e.g. eth1}"
ROTATE="${SENSOR_ROTATE_SECONDS:-300}"
FILES="${SENSOR_RING_FILES:-288}"   # 288 x 5 min = 24 h ring
SNAPLEN="${SENSOR_SNAPLEN:-0}"      # 0 = full packets
chown nobody /data/ingest
exec tcpdump -i "$SENSOR_INTERFACE" -n -s "$SNAPLEN" -U -Z nobody \
     -G "$ROTATE" -W "$FILES" -w "/data/ingest/cap-%Y%m%d-%H%M%S.pcap" ${SENSOR_BPF:-}
