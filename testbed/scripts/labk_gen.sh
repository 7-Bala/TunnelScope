#!/bin/bash
# Lab K (EXP-56 fresh unseen test set for TAC-Gate v2). Reuses sih26-labj containers with labk_tool.py.
#   labk_gen.sh setup | run <v> <s> | mix <v1> <v2> <s> | switch <v1> <v2> <s>
set -uo pipefail
A=sih26-labj-a; B=sih26-labj-b; BIP=10.10.2.55; AIP=10.10.1.55
T="python3 /usr/local/bin/labk_tool.py"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

VARIANTS_K="bulk.nuttcp_udp bulk.socat_tls web.h1_tls_assets web.h1_serial_doc interactive.sshdc interactive.sshed video.mpeg1ts video.h263rtp voip.alaw20 voip.opus_cbr messaging.udp_ack messaging.http_poll email.fetchmail_pop3s email.pyimap_idle icmp.ping_big_slow icmp.ping_tiny_var"

dA() { docker exec "$A" bash -c "$1"; }
dB() { docker exec "$B" bash -c "$1"; }
dBd() { docker exec -d "$B" bash -c "$1"; }
sink() { docker exec -d "$1" bash -c "timeout $(( $3 + 4 )) socat -u UDP-RECV:$2 /dev/null"; }

setup() {
  bash "$HERE/labj_gen.sh" setup
  docker cp "$HERE/../images/labk/labk_tool.py" "$A:/usr/local/bin/labk_tool.py"
  docker cp "$HERE/../images/labk/labk_tool.py" "$B:/usr/local/bin/labk_tool.py"
  docker exec "$B" bash -c "chmod +x /usr/local/bin/labk_tool.py; ss -lnt | grep -q ':63102 ' || (nohup python3 /usr/local/bin/labk_tool.py serve >/tmp/labk_serve.log 2>&1 &)"
  docker exec "$B" bash -c "ss -lnt | grep -q ':63110 ' || (nohup socat -U OPENSSL-LISTEN:63110,reuseaddr,fork,cert=/tmp/tls/c.pem,key=/tmp/tls/k.pem,verify=0 OPEN:/srv/files/archive.bin >/tmp/socat_tls.log 2>&1 &)"
  docker exec "$A" bash -c "chmod +x /usr/local/bin/labk_tool.py"
}

SSHO="-o StrictHostKeyChecking=no -o LogLevel=ERROR -i /root/.ssh/id_ed25519"
SSH="ssh $SSHO"

typed() {
  dA "timeout $1 expect -c '
    set timeout 20
    set env(TERM) xterm
    set stty_init {rows 40 cols 120}
    spawn $2
    after 1200
    set items $3
    while {1} {
      set c [lindex \$items [expr {int(rand()*[llength \$items])}]]
      foreach ch [split \$c {}] { send -- \$ch; after [expr {$4+int(rand()*$5)}] }
      send -- \"$8\"
      after [expr {$6+int(rand()*$7)}]
    }'" >/dev/null 2>&1
}

rnd() { echo "\$(awk 'BEGIN{srand(); print $1+rand()*$2}')"; }

talk() {
  docker exec "$1" bash -c "end=\$((SECONDS+$2)); while [ \$SECONDS -lt \$end ]; do s=\$(awk 'BEGIN{srand(); print $4+rand()*3}'); timeout \$s gst-launch-1.0 -q $3 >/dev/null 2>&1; sleep \$(awk 'BEGIN{srand(); print $5+rand()*2}'); done"
}

DCLINES='{{2 3 + p} {10 4 * p} {100 7 / p} {5 5 ^ p} {9 9 * p} {20 6 - p}}'
EDLINES='{{a} {hello world} {.} {1p} {s/world/tunnel/} {1p} {q}}'

v() {
  local name="$1" dur="$2"
  case "$name" in
  bulk.nuttcp_udp)
    dA "timeout $dur nuttcp -T $dur -u -R 4m -r -p 5003 $BIP" >/dev/null 2>&1 ;;
  bulk.socat_tls)
    dA "timeout $dur bash -c 'while true; do socat -u OPENSSL:$BIP:63110,verify=0 /dev/null; done'" >/dev/null 2>&1 ;;
  web.h1_tls_assets)
    dA "$T h1_tls_assets $BIP $dur" >/dev/null 2>&1 ;;
  web.h1_serial_doc)
    dA "$T h1_serial_doc $BIP $dur" >/dev/null 2>&1 ;;
  interactive.sshdc)
    typed "$dur" "$SSH -tt root@$BIP dc" "$DCLINES" 70 230 1100 3200 '\\r' ;;
  interactive.sshed)
    typed "$dur" "$SSH -tt root@$BIP ed -s" "$EDLINES" 70 220 1000 2800 '\\r' ;;
  video.mpeg1ts)
    sink "$A" 63200 "$dur"
    dB "timeout $dur ffmpeg -loglevel quiet -re -f lavfi -i testsrc2=size=320x240:rate=25 -c:v mpeg1video -b:v 650k -f mpegts 'udp://$AIP:63200?pkt_size=1316'" >/dev/null 2>&1 ;;
  video.h263rtp)
    sink "$A" 63210 "$dur"; sink "$A" 63211 "$dur"
    dB "timeout $dur ffmpeg -loglevel quiet -re -f lavfi -i testsrc2=size=352x288:rate=15 -c:v h263 -b:v 450k -f rtp rtp://$AIP:63210" >/dev/null 2>&1 ;;
  voip.alaw20)
    sink "$A" 63220 "$dur"; sink "$B" 63220 "$dur"
    talk "$B" "$dur" "audiotestsrc is-live=true freq=310 ! audio/x-raw,rate=8000,channels=1 ! alawenc ! rtppcmapay min-ptime=20000000 max-ptime=20000000 ! udpsink host=$AIP port=63220" 2 1 >/dev/null 2>&1 &
    talk "$A" "$dur" "audiotestsrc is-live=true freq=510 ! audio/x-raw,rate=8000,channels=1 ! alawenc ! rtppcmapay min-ptime=20000000 max-ptime=20000000 ! udpsink host=$BIP port=63220" 2 1 >/dev/null 2>&1; wait ;;
  voip.opus_cbr)
    sink "$A" 63230 "$dur"; sink "$B" 63230 "$dur"
    talk "$B" "$dur" "audiotestsrc is-live=true freq=350 ! audio/x-raw,rate=16000,channels=1 ! audioconvert ! opusenc audio-type=voice bitrate=24000 bitrate-type=cbr frame-size=40 ! rtpopuspay ! udpsink host=$AIP port=63230" 2.5 1 >/dev/null 2>&1 &
    talk "$A" "$dur" "audiotestsrc is-live=true freq=550 ! audio/x-raw,rate=16000,channels=1 ! audioconvert ! opusenc audio-type=voice bitrate=24000 bitrate-type=cbr frame-size=40 ! rtpopuspay ! udpsink host=$BIP port=63230" 2.5 1 >/dev/null 2>&1; wait ;;
  messaging.udp_ack)
    dA "$T udpack $BIP $dur" >/dev/null 2>&1 ;;
  messaging.http_poll)
    dA "$T httppoll $BIP $dur" >/dev/null 2>&1 ;;
  email.fetchmail_pop3s)
    dA "end=\$((SECONDS+$dur)); while [ \$SECONDS -lt \$end ]; do printf 'poll $BIP proto POP3 port 995 user \"lab\" pass \"lab\" ssl no sslcertck keep\n' > /tmp/fmrc_p; chmod 600 /tmp/fmrc_p; timeout 15 fetchmail -f /tmp/fmrc_p --mda 'cat > /dev/null' >/dev/null 2>&1 || true; sleep $(rnd 2.0 4.0); done" >/dev/null 2>&1 ;;
  email.pyimap_idle)
    dA "$T pyimap_idle $BIP $dur" >/dev/null 2>&1 ;;
  icmp.ping_big_slow)
    dA "timeout $dur ping -i 0.8 -s 900 $BIP" >/dev/null 2>&1 ;;
  icmp.ping_tiny_var)
    dA "$T pingtiny $BIP $dur" >/dev/null 2>&1 ;;
  iptfs.sim700)
    sink "$B" 63103 "$dur"
    dA "$T iptfs700 $BIP $dur" >/dev/null 2>&1 ;;
  *) echo "unknown variant $name" >&2; return 2 ;;
  esac
}

case "${1:-}" in
  setup)  setup ;;
  run)    v "$2" "$3" ;;
  mix)    v "$2" "$4" & v "$3" "$4"; wait ;;
  switch) half=$(( $4 / 2 )); v "$2" "$half"; v "$3" "$(( $4 - half ))" ;;
  list)   echo "K: $VARIANTS_K" ;;
  *) echo "usage: $0 setup | run <v> <s> | mix <v1> <v2> <s> | switch <v1> <v2> <s> | list" >&2; exit 2 ;;
esac
