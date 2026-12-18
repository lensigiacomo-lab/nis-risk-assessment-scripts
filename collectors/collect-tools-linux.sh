#!/bin/sh
# NIS Sentinel ((c) 2026 Giacomo Lensi, tutti i diritti riservati, vedi LICENSE) - raccolta risultati degli strumenti di audit (Linux)
#
# Lancia gli strumenti GIA' installati sulla macchina e scrive un solo file JSON:
#   Lynis, OpenSCAP, rkhunter, chkrootkit, ClamAV (e Nmap solo se richiesto con -n)
# Non installa, non aggiorna e non corregge nulla: niente rkhunter --propupd o
# --update, niente oscap --remediate, niente clamscan --remove. Gli strumenti
# possono pero' scrivere propri file di lavoro (per es. in /var/lib/rkhunter).
# Uno strumento assente o interrotto viene dichiarato tale, mai come "pulito".
#
# Uso:  sudo sh collect-tools-linux.sh [opzioni]
#   -o FILE   file di output (senza -o: un file nella cartella corrente, oppure
#             standard output se lo script e' collegato a una pipe o a SSH)
#   -s "..."  strumenti da saltare, es. -s "clamav openscap"
#   -C "..."  cartelle per ClamAV (predefinite: home, tmp, web, opt)
#   -c FILE   contenuto OpenSCAP (datastream ssg-*-ds.xml)
#   -p ID     profilo OpenSCAP
#   -n RETE   Nmap verso un IP o una rete privata che si e' AUTORIZZATI a scandire
# Durata indicativa: 10-60 minuti. Priorita' CPU bassa (nice).

set -u
COLLECTOR_VERSION=1
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
umask 077

OUT=''; SKIP=''; CLAM_DIRS=''; DS=''; PROFILE=''; NMAP_TARGET=''
while getopts 'o:s:C:c:p:n:h' opt; do
  case $opt in
    o) OUT=$OPTARG ;; s) SKIP=$OPTARG ;; C) CLAM_DIRS=$OPTARG ;;
    c) DS=$OPTARG ;; p) PROFILE=$OPTARG ;; n) NMAP_TARGET=$OPTARG ;;
    *) sed -n '2,23p' "$0" >&2; exit 2 ;;
  esac
done
if [ -n "$NMAP_TARGET" ]; then
  echo "$NMAP_TARGET" | grep -Eq '^(10\.[0-9]+|192\.168|172\.(1[6-9]|2[0-9]|3[01]))(\.[0-9]+){2}(/(2[2-9]|3[0-2]))?$' || {
    echo "Nmap: indicare un IP o una rete IPv4 privata (da /22 a /32)." >&2; exit 2; }
fi

HOST=$(hostname 2>/dev/null || echo host)
TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT
trap 'exit 130' INT TERM HUP
TAB=$(printf '\t')
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
sha() { { sha256sum "$1" 2>/dev/null || shasum -a 256 "$1"; } | cut -d' ' -f1; }
json_str() {
  tr -d '\000-\010\013\014\015\016-\037' | head -c 2000 |
    sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e "s/$TAB/ /g" |
    awk 'BEGIN { ORS = ""; print "\"" } NR > 1 { print "\\n" } { print } END { print "\"" }'
}
b64() { base64 | tr -d '\n'; }

: >"$TMP/tools"
# emit NOME STATO RC VERSIONE COMANDO INIZIO FILE_RISULTATO FILE_LOG
emit() {
  [ -s "$TMP/tools" ] && printf ',\n' >>"$TMP/tools"
  {
    printf '    "%s": {"status": "%s", "rc": %d, "version": ' "$1" "$2" "$3"
    printf '%s' "$4" | json_str
    printf ', "command": '; printf '%s' "$5" | json_str
    printf ', "started": "%s", "finished": "%s"' "$6" "$(now)"
    if [ -s "$7" ] && [ "$(wc -c <"$7")" -le 60000000 ]; then
      printf ', "sha256": "%s", "data": "' "$(sha "$7")"; gzip -9 -c "$7" | b64; printf '"'
    fi
    if [ -s "$8" ]; then printf ', "log": '; tail -c 1500 "$8" | json_str; fi
    printf '}'
  } >>"$TMP/tools"
}
skipped() { case " $SKIP " in *" $1 "*) return 0 ;; esac; return 1; }
# usable NOME COMANDO -> 0 se da eseguire; altrimenti registra il motivo
usable() {
  if skipped "$1"; then emit "$1" skipped 0 '' '' "$(now)" /dev/null /dev/null; return 1; fi
  if ! command -v "$2" >/dev/null 2>&1; then emit "$1" absent 127 '' '' "$(now)" /dev/null /dev/null; return 1; fi
  echo "[$(date +%H:%M:%S)] $1 in corso su $HOST ..." >&2
}
# run SECONDI comando... -> imposta RC, STATUS, CMD, START; output in $TMP/out
run() {
  _t=$1; shift
  CMD=$*; START=$(now); STATUS=ran
  if command -v timeout >/dev/null 2>&1; then
    timeout -k 30 "$_t" nice -n 19 "$@" >"$TMP/out" 2>&1 </dev/null
  else
    nice -n 19 "$@" >"$TMP/out" 2>&1 </dev/null
  fi
  RC=$?
  case $RC in 124|137) STATUS=timeout ;; esac
}
ver() { "$@" 2>/dev/null </dev/null | head -n 1; }

# --- Lynis: auditing e hardening del sistema
if usable lynis lynis; then
  run 1800 lynis audit system --quick --no-colors --logfile "$TMP/lynis.log" --report-file "$TMP/lynis.dat"
  emit lynis $STATUS $RC "$(ver lynis show version)" "$CMD" "$START" "$TMP/lynis.dat" "$TMP/out"
fi

# --- OpenSCAP: benchmark di configurazione (serve il contenuto "SCAP Security Guide")
if usable openscap oscap; then
  if [ -z "$DS" ] && [ -r /etc/os-release ]; then
    OSV=$(. /etc/os-release; printf '%s %s' "${ID:-x}" "${VERSION_ID:-x}")
    _id=${OSV% *}; _v=${OSV#* }
    for f in "/usr/share/xml/scap/ssg/content/ssg-$_id$(echo "$_v" | tr -d .)-ds.xml" \
             "/usr/share/xml/scap/ssg/content/ssg-$_id${_v%%.*}-ds.xml"; do
      [ -z "$DS" ] && [ -r "$f" ] && DS=$f
    done
  fi
  if [ -z "$DS" ] || [ ! -r "$DS" ]; then
    emit openscap no_content 1 "$(ver oscap --version)" '' "$(now)" /dev/null /dev/null
  else
    if [ -z "$PROFILE" ]; then
      oscap info --profiles "$DS" 2>/dev/null | cut -d: -f1 >"$TMP/profiles"
      for want in 'cis_level1_server$' 'profile_standard$' '_cis$' '.'; do
        [ -n "$PROFILE" ] || PROFILE=$(grep -E "$want" "$TMP/profiles" | head -n 1)
      done
    fi
    run 2400 oscap xccdf eval --profile "$PROFILE" --results "$TMP/oscap.xml" "$DS"
    emit openscap $STATUS $RC "$(ver oscap --version)" "$CMD" "$START" "$TMP/oscap.xml" "$TMP/out"
  fi
fi

# --- rkhunter: rootkit, backdoor, file di sistema alterati
if usable rkhunter rkhunter; then
  run 2400 rkhunter --check --sk --nocolors --report-warnings-only --logfile "$TMP/rkhunter.log"
  emit rkhunter $STATUS $RC "$(ver rkhunter --version)" "$CMD" "$START" "$TMP/rkhunter.log" "$TMP/out"
fi

# --- chkrootkit: rootkit noti
if usable chkrootkit chkrootkit; then
  run 1200 chkrootkit
  emit chkrootkit $STATUS $RC "$(chkrootkit -V 2>&1 </dev/null | head -n 1)" "$CMD" "$START" "$TMP/out" /dev/null
fi

# --- ClamAV: malware (solo segnalazione, nessuna rimozione)
if usable clamav clamscan; then
  set --
  for d in ${CLAM_DIRS:-/home /root /tmp /var/tmp /srv /var/www /opt}; do [ -d "$d" ] && set -- "$@" "$d"; done
  run 3600 clamscan --recursive --infected --stdout --cross-fs=no --max-filesize=50M --exclude-dir="^$TMP" "$@"
  emit clamav $STATUS $RC "$(ver clamscan --version)" "$CMD" "$START" "$TMP/out" /dev/null
fi

# --- Nmap: solo se richiesto esplicitamente con -n
if [ -n "$NMAP_TARGET" ] && usable nmap nmap; then
  run 2400 nmap -sT -sV --version-light -T3 --top-ports 1000 -oX "$TMP/nmap.xml" "$NMAP_TARGET"
  emit nmap $STATUS $RC "$(ver nmap --version)" "$CMD" "$START" "$TMP/nmap.xml" "$TMP/out"
fi

if [ "$(id -u)" = 0 ]; then ADMIN=true; else ADMIN=false; fi
{
  printf '{\n  "schema": "nis-sentinel-tools/1",\n'
  printf '  "collector": {"name": "collect-tools-linux.sh", "version": "%s"},\n' "$COLLECTOR_VERSION"
  printf '  "platform": "linux",\n  "collected_at": "%s",\n' "$(now)"
  printf '  "host": {"hostname": '; printf '%s' "$HOST" | json_str
  printf ', "os": '; (. /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-}") | json_str
  printf ', "ip": '; hostname -I 2>/dev/null | json_str; printf '},\n'
  printf '  "is_admin": %s,\n  "nmap_target": "%s",\n  "tools": {\n' "$ADMIN" "$NMAP_TARGET"
  cat "$TMP/tools"
  printf '\n  }\n}\n'
} >"$TMP/result.json"

if [ -z "$OUT" ] && [ ! -t 1 ]; then
  cat "$TMP/result.json"
else
  [ -n "$OUT" ] || OUT="./nis-sentinel-tools-$(printf '%s' "$HOST" | tr -c 'A-Za-z0-9._-' '_')-$(date -u +%Y%m%dT%H%M%SZ).json"
  cat "$TMP/result.json" >"$OUT" || exit 1
  # Con sudo il file sarebbe leggibile solo da root: lo si consegna a chi ha lanciato il comando.
  if [ "$ADMIN" = true ] && [ -n "${SUDO_UID:-}" ]; then chown "$SUDO_UID" "$OUT"; fi
  echo "Risultati salvati in: $OUT" >&2
  echo "SHA-256: $(sha "$OUT")" >&2
fi
[ "$ADMIN" = true ] || echo "Nota: eseguito senza root, i risultati sono incompleti." >&2
exit 0
