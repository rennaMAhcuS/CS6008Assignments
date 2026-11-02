#!/usr/bin/env bash
# measure_attack0.sh - quantify the Attack 0 skipped-key exhaustion.
#
# For a given counter gap n it: resets the lab, lets Bob publish and Alice send
# one real frame A1, then injects ONE forged frame (from an "alice" impostor)
# with header n into Bob's mailbox, brings Bob online, and samples the victim's
# peak memory and processing time while he processes it.
#
# Usage:  ./measure_attack0.sh <n> [<n> ...]
# Run from the attacks/ directory; it drives ../../docker-compose.yml.
# Requires: docker compose, python3. Prints a CSV row "n,peak_MiB,seconds".
set -u
LAB="$(cd "$(dirname "$0")/../.." && pwd)"   # dir with docker-compose.yml
# compose project name = lowercased basename, chars outside [a-z0-9_-] removed
VOL=$(basename "$LAB" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9_-]//g')_as3state
TMP=$(mktemp -d)

run_one() {
  local N="$1"
  ( cd "$LAB"
    docker compose down -v >/dev/null 2>&1
    docker compose up -d as3_server >/dev/null 2>&1; sleep 2
    printf '3\n' | timeout 12 docker compose run --rm -T bob >/dev/null 2>&1
    printf '1\nbob\nHELLO-A1\n' | timeout 15 docker compose run --rm -T alice >/dev/null 2>&1 )
  docker run --rm -v "${VOL}":/s alpine:3.20 cat /s/as3_alice.json \
    > "$TMP/alice.json" 2>/dev/null
  local DH
  DH=$(python3 -c "import json,base64;d=json.load(open('$TMP/alice.json'));\
print(base64.b64encode(bytes(d['Sessions']['bob']['St']['DHs']['Pub'])).decode())")
  python3 -c "
import socket,json,base64
s=socket.create_connection(('127.0.0.1',9000))
r=lambda o:(s.sendall((json.dumps(o)+'\n').encode()),s.recv(8192))
r({'type':'register','user':'alice'})
r({'type':'send','frame':{'from':'alice','to':'bob','header':{'dh':'$DH','pn':0,'n':$N},
   'ct':base64.b64encode(b'\0'*48).decode()}})
s.close()"
  ( while ! docker ps --format '{{.Names}}' | grep -q bob_victim; do sleep 0.05; done
    timeout 60 docker stats --format '{{.MemUsage}}' bob_victim ) > "$TMP/mem.log" 2>/dev/null &
  local MP=$!
  ( cd "$LAB"; ( printf '1\nalice\n'; sleep 40 ) | timeout 70 \
      docker compose run --rm -T --name bob_victim bob 2>&1 \
      | grep -iE 'recv <-|DECRYPT' ) > "$TMP/ev.log"
  kill $MP 2>/dev/null
  python3 -c "
import re
def mib(t):
  m=re.match(r'([\d.]+)([KMG])iB',t);
  return None if not m else (float(m.group(1))/1024 if m.group(2)=='K' else float(m.group(1)) if m.group(2)=='M' else float(m.group(1))*1024)
vs=[]
for l in open('$TMP/mem.log'):
  t=re.sub(r'\x1b\[[0-9;?]*[A-Za-z]','',l.split('/')[0]).strip(); v=mib(t)
  if v: vs.append(v)
ts=[]
for l in open('$TMP/ev.log'):
  m=re.search(r'(\d\d):(\d\d):(\d\d)',l)
  if m: ts.append(int(m.group(1))*3600+int(m.group(2))*60+int(m.group(3)))
peak=max(vs) if vs else 0
sec=(ts[-1]-ts[0]) if len(ts)>=2 else -1
print(f'$N,{peak:.1f},{sec}')"
}

echo "n,peak_MiB,seconds"
for N in "$@"; do run_one "$N"; done
( cd "$LAB"; docker compose down -v >/dev/null 2>&1 )
rm -rf "$TMP"
