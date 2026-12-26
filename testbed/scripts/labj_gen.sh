#!/bin/bash
# Lab J (EXP-55) traffic generators. Every variant is distinct from Labs A-H.
#   labj_gen.sh setup                        start servers on labj-b (idempotent)
#   labj_gen.sh run <variant> <s>            single sustained session
#   labj_gen.sh mix <v1> <v2> <s>            simultaneous mixed session
#   labj_gen.sh switch <v1> <v2> <s>         temporal-switching mixed session (v1 first half, v2 second half)
set -uo pipefail
A=sih26-labj-a; B=sih26-labj-b; BIP=10.10.2.55; AIP=10.10.1.55
T="python3 /usr/local/bin/labj_tool.py"

VARIANTS_J="bulk.nuttcp bulk.tarssh web.elinks web.links interactive.sshsqlite interactive.sshlua video.vp9rtp video.h265ts voip.opus_dtx voip.pcmu40 messaging.stomp messaging.tlschat email.fetchmail email.mbsync icmp.pmtu icmp.burst"

dA() { docker exec "$A" bash -c "$1"; }
dB() { docker exec "$B" bash -c "$1"; }
dBd() { docker exec -d "$B" bash -c "$1"; }
sink() { docker exec -d "$1" bash -c "timeout $(( $3 + 4 )) socat -u UDP-RECV:$2 /dev/null"; }

setup() {
  docker exec -i "$B" bash -s <<'IN'
mkdir -p /run/sshd /root/.ssh /tmp/tls /var/run/apache2
python3 /usr/local/bin/labj_tool.py site
[ -f /tmp/tls/k.pem ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/tls/k.pem -out /tmp/tls/c.pem -days 30 -subj "/CN=labj-b" >/dev/null 2>&1
a2enmod ssl headers >/dev/null 2>&1 || true
cat > /etc/apache2/sites-available/labj.conf <<'C'
Listen 8080
Listen 8443
<VirtualHost *:8080>
    DocumentRoot /srv/site
    <Directory /srv/site>
        Require all granted
    </Directory>
</VirtualHost>
<VirtualHost *:8443>
    DocumentRoot /srv/site
    SSLEngine on
    SSLCertificateFile /tmp/tls/c.pem
    SSLCertificateKeyFile /tmp/tls/k.pem
    <Directory /srv/site>
        Require all granted
    </Directory>
</VirtualHost>
C
a2dissite 000-default >/dev/null 2>&1 || true
a2ensite labj >/dev/null 2>&1 || true
ss -lnt | grep -q ":8080 " || apachectl -k start >/dev/null 2>&1 || true
ss -lnt | grep -q ":22 " || /usr/sbin/sshd
id lab >/dev/null 2>&1 || (useradd -m lab && echo "lab:lab" | chpasswd)
if [ ! -d /home/lab/Maildir/new ]; then
python3 - <<'PY'
import os, random
random.seed(55)
d = "/home/lab/Maildir"
for s in ("new", "cur", "tmp"):
    os.makedirs(f"{d}/{s}", exist_ok=True)
for i in range(60):
    body = os.urandom(random.choice([800, 3_000, 12_000, 48_000, 160_000, 320_000])).hex()
    with open(f"{d}/new/17950000{i:02d}.M1P1.labj-b", "w") as f:
        f.write(f"From: sender@labj\nTo: lab@labj-b\nSubject: j{i}\nDate: Sat, 26 Dec 2026 10:00:00 +0000\n\n{body}\n")
PY
chown -R lab:lab /home/lab/Maildir
fi
cat > /tmp/dovecot.conf <<'C'
protocols = imap pop3
listen = *
disable_plaintext_auth = no
auth_mechanisms = plain login
mail_location = maildir:~/Maildir
passdb {
  driver = pam
}
userdb {
  driver = passwd
}
ssl = yes
ssl_cert = </tmp/tls/c.pem
ssl_key = </tmp/tls/k.pem
log_path = /tmp/dovecot.log
C
ss -lnt | grep -q ":993 " || dovecot -c /tmp/dovecot.conf
ss -lnt | grep -q ":5001 " || (nohup nuttcp -S --nofork >/tmp/nuttcp.log 2>&1 &)
ss -lnt | grep -q ":61613 " || (nohup python3 /usr/local/bin/labj_tool.py serve >/tmp/serve.log 2>&1 &)
IN
  docker exec -i "$A" bash -s <<IN
[ -f /root/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519
[ -f /tmp/payload.bin ] || head -c 80000000 /dev/urandom > /tmp/payload.bin
mkdir -p /root/MailLocal/cur /root/MailLocal/new /root/MailLocal/tmp
cat > /root/.mbsyncrc <<'MC'
IMAPAccount labj
Host $BIP
User lab
Pass lab
SSLType IMAPS
CertificateFile /tmp/labj-b.pem

IMAPStore labj-remote
Account labj

MaildirStore labj-local
Path /root/MailLocal/
Inbox /root/MailLocal/

Channel labj-sync
Far :labj-remote:
Near :labj-local:
Patterns INBOX
Create Near
Sync Pull
Expunge None
MC
IN
  docker exec "$B" cat /tmp/tls/c.pem | docker exec -i "$A" bash -c "cat > /tmp/labj-b.pem"
  docker exec "$A" cat /root/.ssh/id_ed25519.pub | docker exec -i "$B" bash -c "cat > /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys"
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

SQLLINES='{{SELECT 1+1;} {CREATE TABLE IF NOT EXISTS t(id INT, v TEXT);} {INSERT INTO t VALUES(1,"alpha");} {SELECT * FROM t;} {SELECT count(*) FROM t;} {.tables} {.schema}}'
LUALINES='{{print(1+2)} {local t={1,2,3}; print(#t)} {print(string.upper("tunnel"))} {for i=1,5 do print(i*i) end} {print(math.pi*2)} {print(os.date())}}'

v() {
  local name="$1" dur="$2"
  case "$name" in
  bulk.nuttcp)
    dA "timeout $dur nuttcp -T $dur -r -p 5002 $BIP" >/dev/null 2>&1 ;;
  bulk.tarssh)
    dA "timeout $dur bash -c 'while true; do tar -cf - /tmp/payload.bin | $SSH root@$BIP \"cat > /dev/null\"; done'" >/dev/null 2>&1 ;;
  web.elinks)
    dA "end=\$((SECONDS+$dur)); while [ \$SECONDS -lt \$end ]; do timeout 15 elinks -dump -no-references https://$BIP:8443/page\$((RANDOM%36)).html >/dev/null 2>&1; sleep $(rnd 1.2 3.5); done" >/dev/null 2>&1 ;;
  web.links)
    dA "end=\$((SECONDS+$dur)); while [ \$SECONDS -lt \$end ]; do timeout 15 links -dump http://$BIP:8080/page\$((RANDOM%36)).html >/dev/null 2>&1; sleep $(rnd 1.2 3.5); done" >/dev/null 2>&1 ;;
  interactive.sshsqlite)
    typed "$dur" "$SSH -tt root@$BIP sqlite3 /tmp/labj.db" "$SQLLINES" 60 220 1100 3200 '\\r' ;;
  interactive.sshlua)
    typed "$dur" "$SSH -tt root@$BIP lua5.4 -i" "$LUALINES" 60 210 1000 3000 '\\r' ;;
  video.vp9rtp)
    sink "$A" 6200 "$dur"; sink "$A" 6201 "$dur"
    dB "timeout $dur ffmpeg -loglevel quiet -re -f lavfi -i testsrc2=size=320x240:rate=15 -c:v libvpx-vp9 -deadline realtime -cpu-used 8 -b:v 500k -g 30 -strict experimental -f rtp rtp://$AIP:6200" >/dev/null 2>&1 ;;
  video.h265ts)
    sink "$A" 6210 "$dur"
    dB "timeout $dur ffmpeg -loglevel quiet -re -f lavfi -i testsrc2=size=320x240:rate=15 -c:v libx265 -preset ultrafast -tune zerolatency -b:v 600k -f mpegts udp://$AIP:6210?pkt_size=1316" >/dev/null 2>&1 ;;
  voip.opus_dtx)
    sink "$A" 6220 "$dur"; sink "$B" 6220 "$dur"
    talk "$B" "$dur" "audiotestsrc is-live=true freq=320 ! audio/x-raw,rate=16000,channels=1 ! audioconvert ! opusenc audio-type=voice dtx=true bitrate=16000 ! rtpopuspay ! udpsink host=$AIP port=6220" 2 1 >/dev/null 2>&1 &
    talk "$A" "$dur" "audiotestsrc is-live=true freq=520 ! audio/x-raw,rate=16000,channels=1 ! audioconvert ! opusenc audio-type=voice dtx=true bitrate=16000 ! rtpopuspay ! udpsink host=$BIP port=6220" 2 1 >/dev/null 2>&1; wait ;;
  voip.pcmu40)
    sink "$A" 6230 "$dur"; sink "$B" 6230 "$dur"
    talk "$B" "$dur" "audiotestsrc is-live=true freq=340 ! audio/x-raw,rate=8000,channels=1 ! mulawenc ! rtppcmupay min-ptime=40000000 max-ptime=40000000 ! udpsink host=$AIP port=6230" 2.5 1.2 >/dev/null 2>&1 &
    talk "$A" "$dur" "audiotestsrc is-live=true freq=540 ! audio/x-raw,rate=8000,channels=1 ! mulawenc ! rtppcmupay min-ptime=40000000 max-ptime=40000000 ! udpsink host=$BIP port=6230" 2.5 1.2 >/dev/null 2>&1; wait ;;
  messaging.stomp)
    dA "$T stomp $BIP $dur" >/dev/null 2>&1 ;;
  messaging.tlschat)
    dA "$T tlschat $BIP $dur" >/dev/null 2>&1 ;;
  email.fetchmail)
    dA "end=\$((SECONDS+$dur)); while [ \$SECONDS -lt \$end ]; do printf 'poll $BIP proto IMAP port 993 user \"lab\" pass \"lab\" ssl no sslcertck keep\n' > /tmp/fmrc; chmod 600 /tmp/fmrc; timeout 15 fetchmail -f /tmp/fmrc --mda 'cat > /dev/null' >/dev/null 2>&1 || true; sleep $(rnd 2.0 4.5); done" >/dev/null 2>&1 ;;
  email.mbsync)
    dA "end=\$((SECONDS+$dur)); while [ \$SECONDS -lt \$end ]; do rm -rf /root/MailLocal/new/* /root/MailLocal/cur/*; timeout 15 mbsync -q labj-sync >/dev/null 2>&1 || true; sleep $(rnd 2.0 4.5); done" >/dev/null 2>&1 ;;
  icmp.pmtu)
    dA "$T pmtu $BIP $dur" >/dev/null 2>&1 ;;
  icmp.burst)
    dA "end=\$((SECONDS+$dur)); while [ \$SECONDS -lt \$end ]; do ping -c \$((4+RANDOM%4)) -i 0.2 -s \$((48+RANDOM%120)) $BIP >/dev/null 2>&1; sleep $(rnd 2.0 4.0); done" >/dev/null 2>&1 ;;
  iptfs.sim)
    sink "$B" 61615 "$dur"
    dA "$T iptfs $BIP $dur" >/dev/null 2>&1 ;;
  *) echo "unknown variant $name" >&2; return 2 ;;
  esac
}

case "${1:-}" in
  setup)  setup ;;
  run)    v "$2" "$3" ;;
  mix)    v "$2" "$4" & v "$3" "$4"; wait ;;
  switch) half=$(( $4 / 2 )); v "$2" "$half"; v "$3" "$(( $4 - half ))" ;;
  list)   echo "J: $VARIANTS_J" ;;
  *) echo "usage: $0 setup | run <v> <s> | mix <v1> <v2> <s> | switch <v1> <v2> <s> | list" >&2; exit 2 ;;
esac
