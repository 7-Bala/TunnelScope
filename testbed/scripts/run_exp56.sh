#!/bin/bash
# EXP-56 capture harness (Lab K — fresh unseen test set for TAC-Gate v2).
set -uo pipefail
DUR="${1:-18}"
MIN_PKTS=20
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUB="exp56"
OUT="$HERE/../captures/$SUB"
mkdir -p "$OUT"
R=sih26-router
GEN="$HERE/labk_gen.sh"

VARIANTS_K="bulk.nuttcp_udp bulk.socat_tls web.h1_tls_assets web.h1_serial_doc interactive.sshdc interactive.sshed video.mpeg1ts video.h263rtp voip.alaw20 voip.opus_cbr messaging.udp_ack messaging.http_poll email.fetchmail_pop3s email.pyimap_idle icmp.ping_big_slow icmp.ping_tiny_var"
MIX_PAIRS="bulk.socat_tls+interactive.sshdc voip.alaw20+interactive.sshed video.mpeg1ts+interactive.sshdc web.h1_tls_assets+voip.opus_cbr messaging.udp_ack+email.pyimap_idle video.h263rtp+messaging.http_poll"

conf_of() {
    case "$1" in
        aes128gcm) echo "$HERE/../configs/exp55" ;;
        aes256gcm) echo "$HERE/../configs/exp55" ;;
        tfc1400)   echo "$HERE/../configs/exp55" ;;
        tfc1500)   echo "$HERE/../configs/exp56" ;;
    esac
}
child_of() {
    case "$1" in
        aes128gcm) echo e55a ;;
        aes256gcm) echo e55b ;;
        tfc1400)   echo e55t ;;
        tfc1500)   echo e56t ;;
    esac
}
netem_of() {
    case "$1" in
        k4)  echo "delay 20ms rate 4mbit limit 120" ;;
        k30) echo "delay 10ms rate 30mbit limit 120" ;;
    esac
}
stop_capture() {
    for _ in 1 2 3 4 5; do
        docker exec "$R" pkill -INT tcpdump >/dev/null 2>&1
        sleep 1
        docker exec "$R" pgrep tcpdump >/dev/null 2>&1 || return 0
    done
}
cleanup_gens() {
    docker exec sih26-labj-a pkill -f "expect|gst-launch|ffmpeg|nuttcp|socat|fetchmail|labk_tool.py [a-z_0-9]+ 10|ping " >/dev/null 2>&1 || true
    docker exec sih26-labj-b pkill -f "gst-launch|ffmpeg" >/dev/null 2>&1 || true
}
set_suite() {
    local suite="$1" child cdir
    child=$(child_of "$suite"); cdir=$(conf_of "$suite")
    for s in alice bob; do
        for c in e55a e55b e55t e56t; do
            docker exec "sih26-$s-pq" swanctl --terminate --ike "$c" >/dev/null 2>&1 || true
        done
        docker cp "$cdir/$s-$suite.conf" "sih26-$s-pq:/tmp/e56.conf" >/dev/null
        docker exec "sih26-$s-pq" swanctl --load-all --file /tmp/e56.conf >/dev/null 2>&1
    done
    docker exec sih26-alice-pq swanctl --initiate --child "$child" --timeout 15000 >/dev/null 2>&1
    docker exec sih26-alice-pq swanctl --list-sas > "$OUT/K-$suite.swanctl.txt" 2>&1
    grep -q INSTALLED "$OUT/K-$suite.swanctl.txt" || { echo "FATAL: $suite tunnel not installed"; exit 4; }
    docker exec sih26-labj-a ping -c 2 -W 3 10.10.2.55 >/dev/null 2>&1 || { echo "FATAL: no path through $suite tunnel"; exit 4; }
    echo ">>> tunnel UP: $suite ($child)"
}
set_profile() {
    local prof="$1" ne
    ne=$(netem_of "$prof")
    for dev in eth0 eth1; do
        docker exec "$R" tc qdisc del dev "$dev" root >/dev/null 2>&1 || true
        [ -n "$ne" ] && docker exec "$R" tc qdisc replace dev "$dev" root netem $ne >/dev/null 2>&1
    done
    docker exec "$R" tc qdisc show dev eth0 > "$OUT/netem-K-$prof.txt" 2>&1
}
capture_one() {
    local tag="$1" suite="$2" prof="$3" group="$4" cls="$5" var="$6" dur="$7"; shift 7
    [ -s "$OUT/$tag.pkts.csv.gz" ] && grep -q "^$tag," "$OUT/manifest.csv" 2>/dev/null && return 0
    rm -f "$OUT/$tag.pkts.csv.gz" "$OUT/$tag.pkts.csv.gz.tmp"
    local attempt npk sha
    for attempt in 1 2; do
        docker exec "$R" pkill tcpdump >/dev/null 2>&1 || true
        docker exec -d "$R" bash -c "rm -f /captures/$SUB/$tag.pcap; tcpdump -i eth0 -s 96 -w /captures/$SUB/$tag.pcap 'ip proto 50 and host 10.10.1.20 and host 10.10.2.20' >/dev/null 2>&1"
        sleep 1
        bash "$GEN" "$@" "$dur" >/dev/null 2>&1
        sleep 2
        stop_capture
        cleanup_gens
        npk=$(tshark -r "$OUT/$tag.pcap" -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')
        [ "$npk" -ge "$MIN_PKTS" ] && break
        echo "    retry $tag (only $npk packets on attempt $attempt)"
        sleep 2
    done
    tshark -r "$OUT/$tag.pcap" -T fields -e frame.time_relative -e ip.src -e ip.len 2>/dev/null \
      | awk -v a="10.10.1.20" 'BEGIN{OFS=","; print "t","dir","len"} {print $1, ($2==a?"out":"in"), $3}' | gzip -9 > "$OUT/$tag.pkts.csv.gz.tmp"
    mv "$OUT/$tag.pkts.csv.gz.tmp" "$OUT/$tag.pkts.csv.gz"
    npk=$(($(gzip -dc "$OUT/$tag.pkts.csv.gz" | wc -l) - 1))
    sha=$(shasum -a 256 "$OUT/$tag.pcap" | cut -d' ' -f1)
    [ -s "$OUT/manifest.csv" ] || echo "tag,lab,group,suite,profile,class,variant,packets,attempts,pcap_sha256" > "$OUT/manifest.csv"
    echo "$tag,K,$group,$suite,$prof,$cls,$var,$npk,$attempt,$sha" >> "$OUT/manifest.csv"
    echo "=== $tag group=$group packets=$npk attempts=$attempt"
    sleep 2
}

bash "$GEN" setup || { echo "FATAL: setup failed"; exit 3; }

set_suite aes128gcm
set_profile k4
for v in $VARIANTS_K; do
    capture_one "exp56-K-aes128gcm-k4-$v" aes128gcm k4 single "${v%%.*}" "$v" "$DUR" run "$v"
done

set_suite aes256gcm
set_profile k30
for v in $VARIANTS_K; do
    capture_one "exp56-K-aes256gcm-k30-$v" aes256gcm k30 single "${v%%.*}" "$v" "$DUR" run "$v"
done
for pair in $MIX_PAIRS; do
    va="${pair%+*}"; vb="${pair#*+}"
    capture_one "exp56-K-aes256gcm-k30-mixsim-$va+$vb" aes256gcm k30 mix_sim mixed "$pair" "$DUR" mix "$va" "$vb"
    capture_one "exp56-K-aes256gcm-k30-mixsw-$va+$vb" aes256gcm k30 mix_sw mixed_switch "$pair" "$(( DUR + 12 ))" switch "$va" "$vb"
done
capture_one "exp56-K-aes256gcm-k30-iptfs.sim700" aes256gcm k30 shaped iptfs iptfs.sim700 20 run iptfs.sim700

set_suite tfc1400
set_profile k30
capture_one "exp56-K-tfc1400-k30-bulk.socat_tls" tfc1400 k30 shaped tfc bulk.socat_tls 20 run bulk.socat_tls
capture_one "exp56-K-tfc1400-k30-interactive.sshdc" tfc1400 k30 shaped tfc interactive.sshdc 20 run interactive.sshdc

set_suite tfc1500
set_profile k30
capture_one "exp56-K-tfc1500-k30-web.h1_tls_assets" tfc1500 k30 shaped tfc web.h1_tls_assets 20 run web.h1_tls_assets

for dev in eth0 eth1; do docker exec "$R" tc qdisc del dev "$dev" root >/dev/null 2>&1 || true; done
for s in alice bob; do
    for c in e55a e55b e55t e56t; do docker exec "sih26-$s-pq" swanctl --terminate --ike "$c" >/dev/null 2>&1 || true; done
    docker exec "sih26-$s-pq" rm -f /tmp/e56.conf >/dev/null 2>&1 || true
done
echo "DONE Lab K: $(ls "$OUT"/exp56-K-*.pkts.csv.gz | wc -l | tr -d ' ') tables"
