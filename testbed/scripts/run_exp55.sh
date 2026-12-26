#!/bin/bash
# EXP-55 capture harness (Lab J — strictly unseen final test set for TAC-Gate).
# Captures behind alice-pq / bob-pq on keyless sih26-router (-s 96), reduces each pcap
# to a compact per-packet table (t, dir, len) in testbed/captures/exp55/<tag>.pkts.csv.gz,
# and hashes every pcap in manifest.csv.
#
# Sets captured:
#   - singles:   16 unseen variants x 2 link profiles (j3: 3mbit/30ms, j40: 40mbit) = 32
#                (j3 uses aes128gcm16; j40 uses aes256gcm16)
#   - mix_sim:   6 simultaneous pairs on j40 (bulk+interactive, voip+interactive, bulk+icmp,
#                video+interactive, web+voip, messaging+email) = 6
#   - mix_sw:    6 temporal-switching pairs on j40 (first half v1, second half v2) = 6
#   - neg_ctrl:  4 matched variants on j40 under aes128gcm16 (paired against j40 aes256gcm16) = 4
#   - shaped:    2 real strongSwan tfc_padding=1400 sessions (bulk.tarssh, interactive.sshsqlite)
#                + 1 constant-rate IP-TFS UDP simulator (iptfs.sim) = 3
# Total: 51 sessions. Resumable (skips tags already present in both table and manifest).
set -uo pipefail
DUR="${1:-30}"
MIN_PKTS=25
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUB="exp55"
OUT="$HERE/../captures/$SUB"
mkdir -p "$OUT"
R=sih26-router
GEN="$HERE/labj_gen.sh"

VARIANTS_J="bulk.nuttcp bulk.tarssh web.elinks web.links interactive.sshsqlite interactive.sshlua video.vp9rtp video.h265ts voip.opus_dtx voip.pcmu40 messaging.stomp messaging.tlschat email.fetchmail email.mbsync icmp.pmtu icmp.burst"
MIX_PAIRS="bulk.tarssh+interactive.sshsqlite voip.pcmu40+interactive.sshlua bulk.nuttcp+icmp.burst video.h265ts+interactive.sshsqlite web.elinks+voip.opus_dtx messaging.stomp+email.fetchmail"
NEG_VARIANTS="bulk.tarssh web.elinks interactive.sshsqlite voip.pcmu40"

child_of() {
    case "$1" in
        aes128gcm) echo e55a ;;
        aes256gcm) echo e55b ;;
        tfc1400)   echo e55t ;;
    esac
}
netem_of() {
    case "$1" in
        j3)  echo "delay 30ms rate 3mbit limit 120" ;;
        j40) echo "rate 40mbit limit 120" ;;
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
    docker exec sih26-labj-a pkill -f "expect|gst-launch|ffmpeg|nuttcp|tar -cf|elinks|links|fetchmail|mbsync|labj_tool.py [a-z]+ 10|ping " >/dev/null 2>&1 || true
    docker exec sih26-labj-b pkill -f "gst-launch|ffmpeg|socat" >/dev/null 2>&1 || true
}

set_suite() {
    local suite="$1" child
    child=$(child_of "$suite")
    for s in alice bob; do
        for c in e55a e55b e55t; do
            docker exec "sih26-$s-pq" swanctl --terminate --ike "$c" >/dev/null 2>&1 || true
        done
        docker cp "$HERE/../configs/exp55/$s-$suite.conf" "sih26-$s-pq:/tmp/e55.conf" >/dev/null
        docker exec "sih26-$s-pq" swanctl --load-all --file /tmp/e55.conf >/dev/null 2>&1
    done
    docker exec sih26-alice-pq swanctl --initiate --child "$child" --timeout 15000 >/dev/null 2>&1
    docker exec sih26-alice-pq swanctl --list-sas > "$OUT/J-$suite.swanctl.txt" 2>&1
    grep -q INSTALLED "$OUT/J-$suite.swanctl.txt" || { echo "FATAL: $suite tunnel not installed"; cat "$OUT/J-$suite.swanctl.txt"; exit 4; }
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
    docker exec "$R" tc qdisc show dev eth0 > "$OUT/netem-J-$prof.txt" 2>&1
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
    echo "$tag,J,$group,$suite,$prof,$cls,$var,$npk,$attempt,$sha" >> "$OUT/manifest.csv"
    echo "=== $tag group=$group packets=$npk attempts=$attempt"
    sleep 2
}

echo ">>> setting up Lab J endpoints"
bash "$GEN" setup || { echo "FATAL: setup failed"; exit 3; }

# 1. j3 singles + j40 negative-control paired runs (aes128gcm)
set_suite aes128gcm
set_profile j3
for v in $VARIANTS_J; do
    capture_one "exp55-J-aes128gcm-j3-$v" aes128gcm j3 single "${v%%.*}" "$v" "$DUR" run "$v"
done

set_profile j40
for v in $NEG_VARIANTS; do
    capture_one "exp55-J-aes128gcm-j40-$v-neg" aes128gcm j40 neg_ctrl "${v%%.*}" "$v" "$DUR" run "$v"
done

# 2. j40 singles + simultaneous mix + temporal-switching mix + iptfs_sim (aes256gcm)
set_suite aes256gcm
set_profile j40
for v in $VARIANTS_J; do
    capture_one "exp55-J-aes256gcm-j40-$v" aes256gcm j40 single "${v%%.*}" "$v" "$DUR" run "$v"
done

for pair in $MIX_PAIRS; do
    va="${pair%+*}"; vb="${pair#*+}"
    capture_one "exp55-J-aes256gcm-j40-mixsim-$va+$vb" aes256gcm j40 mix_sim mixed "$pair" "$DUR" mix "$va" "$vb"
    sw_dur=$(( DUR + 10 ))
    capture_one "exp55-J-aes256gcm-j40-mixsw-$va+$vb" aes256gcm j40 mix_sw mixed_switch "$pair" "$sw_dur" switch "$va" "$vb"
done

capture_one "exp55-J-aes256gcm-j40-iptfs.sim" aes256gcm j40 shaped iptfs iptfs.sim 25 run iptfs.sim

# 3. Real strongSwan RFC 4303 §2.7 TFC padding=1400
set_suite tfc1400
set_profile j40
capture_one "exp55-J-tfc1400-j40-bulk.tarssh" tfc1400 j40 shaped tfc bulk.tarssh 25 run bulk.tarssh
capture_one "exp55-J-tfc1400-j40-interactive.sshsqlite" tfc1400 j40 shaped tfc interactive.sshsqlite 25 run interactive.sshsqlite

for dev in eth0 eth1; do docker exec "$R" tc qdisc del dev "$dev" root >/dev/null 2>&1 || true; done
for s in alice bob; do
    for c in e55a e55b e55t; do docker exec "sih26-$s-pq" swanctl --terminate --ike "$c" >/dev/null 2>&1 || true; done
    docker exec "sih26-$s-pq" rm -f /tmp/e55.conf >/dev/null 2>&1 || true
done
echo "DONE Lab J: $(ls "$OUT"/exp55-J-*.pkts.csv.gz | wc -l | tr -d ' ') tables"
