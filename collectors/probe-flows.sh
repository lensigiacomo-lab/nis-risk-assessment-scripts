#!/bin/sh
# NIS Sentinel ((c) 2026 Giacomo Lensi, tutti i diritti riservati, vedi LICENSE) - prova di raggiungibilita' tra zone di rete (segmentazione).
# Eseguirlo su una macchina di un ALTRO segmento rispetto al computer di Sentinel: sh probe-flows.sh
# Apre solo connessioni TCP verso gli indirizzi qui sotto (generati da Sentinel dalle zone dichiarate)
# e scrive flussi-<host>.json nella cartella corrente. Non invia dati, non serve sudo, non installa nulla.
# Stati: open = servizio raggiungibile; refused = porta chiusa ma host raggiungibile; filtered = nessuna risposta.
TARGETS='
__TARGETS__
'
H=$(hostname 2>/dev/null || echo sconosciuto)
OUT="flussi-$H.json"

addresses() {
  if command -v ip >/dev/null 2>&1; then ip -4 -o addr show 2>/dev/null | awk '{split($4,a,"/"); print a[1]}'
  else ifconfig 2>/dev/null | awk '/inet /{print $2}' | sed 's/addr://'; fi | grep -v '^127\.'
}

probe() {  # $1 ip, $2 port -> open | refused | filtered
  if command -v bash >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1; then
    m=$(timeout 2 bash -c "exec 3<>/dev/tcp/$1/$2" 2>&1); rc=$?
    if [ $rc -eq 0 ]; then echo open; elif echo "$m" | grep -qi refused; then echo refused; else echo filtered; fi
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import socket,sys
s=socket.socket(); s.settimeout(2)
try: r=s.connect_ex((sys.argv[1],int(sys.argv[2])))
except OSError: r=-1
print("open" if r==0 else "refused" if r in (61,111) else "filtered")' "$1" "$2"
  elif command -v nc >/dev/null 2>&1; then
    if nc -z -w 2 "$1" "$2" >/dev/null 2>&1; then echo open; else echo filtered; fi
  else echo none; fi
}

[ "$(probe 127.0.0.1 1)" = none ] && { echo "Serve bash con timeout, python3 oppure nc"; exit 1; }
echo "NIS Sentinel: prova dei flussi da $H ..."
{
  printf '{"schema":"nis-sentinel-flows/1","observed_at":"%s","source":{"hostname":"%s","addresses":[' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$H"
  addresses | awk 'BEGIN{ORS=""} {printf "%s\"%s\"", (NR>1?",":""), $1}'
  printf ']},"results":['
  first=1
  echo "$TARGETS" | while read -r ip ports; do
    [ -n "$ip" ] || continue
    for p in $ports; do
      st=$(probe "$ip" "$p")
      [ $first -eq 1 ] || printf ','
      first=0
      printf '{"ip":"%s","port":%s,"state":"%s"}' "$ip" "$p" "$st"
    done
  done
  printf ']}\n'
} > "$OUT"
echo "Risultati salvati in: $OUT (da importare nella pagina Segmentazione di Sentinel)"
