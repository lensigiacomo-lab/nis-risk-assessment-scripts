#!/bin/sh
# NIS Sentinel ((c) 2026 Giacomo Lensi, tutti i diritti riservati, vedi LICENSE) - installa gli strumenti di audit su Ubuntu/Debian ed esegue l'assessment
#
# Usare solo su macchine proprie o con il consenso scritto del proprietario:
# a differenza degli script di raccolta, questo INSTALLA programmi.
#
# Uso:  sudo sh install-tools-ubuntu.sh            installa soltanto
#       sudo sh install-tools-ubuntu.sh --assess   installa, poi esegue collect-linux.sh e
#                                                  collect-tools-linux.sh (stessa cartella)
#                                                  -> controlli.json, strumenti.json e rapporto.txt
#       sudo sh install-tools-ubuntu.sh --base     NON installa: solo collect-linux.sh
#       sudo sh install-tools-ubuntu.sh --remove   rimuove i soli pacchetti installati da qui
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
export DEBIAN_FRONTEND=noninteractive
STATE=/var/lib/nis-sentinel
LIST=$STATE/installed-packages
MODE=${1:-install}
DIR=$(cd "$(dirname "$0")" && pwd) || exit 1
say() { echo; echo "==> $*"; }
case $MODE in install|--assess|--base|--remove) ;; *) sed -n '2,14p' "$0"; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "Eseguire con sudo." >&2; exit 1; }

installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }
apt() { apt-get -o DPkg::Lock::Timeout=300 "$@"; }

if [ "$MODE" = --remove ]; then
  [ -s "$LIST" ] || { echo "Nessun pacchetto installato da questo script."; exit 0; }
  # shellcheck disable=SC2046
  apt remove -y $(cat "$LIST") && rm -f "$LIST" && rmdir "$STATE"
  exit $?
fi

if [ "$MODE" != --base ]; then
  command -v apt-get >/dev/null 2>&1 || { echo "Serve Ubuntu o Debian (apt)." >&2; exit 1; }
  VERSION_ID=$(. /etc/os-release 2>/dev/null; echo "${VERSION_ID:-}")
  PKGS='lynis rkhunter chkrootkit clamav clamav-freshclam'
  # I profili OpenSCAP distribuiti da Ubuntu coprono solo queste versioni.
  case $VERSION_ID in 22.04|24.04) PKGS="$PKGS openscap-scanner ssg-debderived" ;; esac
  say "Aggiornamento dell'elenco dei pacchetti"
  apt update -q || echo "ATTENZIONE: elenco non aggiornato, la macchina e' collegata a Internet?" >&2
  MISSING=''
  for p in $PKGS; do
    if installed "$p"; then echo "gia' presente: $p"; continue; fi
    say "Installazione di $p"
    if apt install -y -q --no-install-recommends "$p" </dev/null && installed "$p"; then
      mkdir -p "$STATE"; echo "$p" >>"$LIST"
    else
      MISSING="$MISSING $p"
    fi
  done
  if installed clamav-freshclam; then
    say "Scaricamento delle firme antivirus (puo' richiedere alcuni minuti)"
    systemctl start clamav-freshclam >/dev/null 2>&1
    n=0
    until ls /var/lib/clamav/daily.c?d >/dev/null 2>&1 && ls /var/lib/clamav/main.c?d >/dev/null 2>&1; do
      n=$((n + 1)); [ "$n" -gt 60 ] && { echo "ATTENZIONE: firme non ancora pronte, ClamAV risultera' incompleto." >&2; break; }
      sleep 10
    done
  fi
  [ -z "$MISSING" ] || echo "ATTENZIONE: non installati:$MISSING" >&2
  [ "$MODE" = install ] && { say "Strumenti pronti."; exit 0; }
fi

cd "$DIR" || exit 1
say "Controlli NIS2 di Sentinel (circa un minuto)"
sh ./collect-linux.sh -o controlli.json || echo "ATTENZIONE: controlli non riusciti" >&2
if [ "$MODE" = --assess ]; then
  say "Strumenti di audit (da 10 minuti a oltre un'ora, non chiudere la finestra)"
  sh ./collect-tools-linux.sh -o strumenti.json || echo "ATTENZIONE: strumenti non riusciti" >&2
fi
say "Rapporto di testo leggibile"
if command -v python3 >/dev/null 2>&1; then
  set --
  for f in controlli.json strumenti.json; do [ -f "$f" ] && set -- "$@" "$f"; done
  [ $# -gt 0 ] && python3 ./rapporto-txt.py "$@" -o rapporto.txt || echo "ATTENZIONE: rapporto di testo non creato" >&2
else
  echo "ATTENZIONE: python3 assente, rapporto di testo non creato" >&2
fi
for f in controlli.json strumenti.json rapporto.txt; do
  if [ -f "$f" ] && [ -n "${SUDO_UID:-}" ]; then chown "$SUDO_UID" "$f"; fi
done
say "Fine."
