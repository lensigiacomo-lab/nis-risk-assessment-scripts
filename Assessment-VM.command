#!/bin/bash
# Copyright (c) 2026 Giacomo Lensi. Tutti i diritti riservati. Vedi LICENSE.
# SPDX-License-Identifier: LicenseRef-Lensi-Proprietary
# NIS Sentinel - assessment guidato di una macchina Ubuntu/Debian dal Mac (doppio clic).
# Copia gli script in una cartella temporanea della macchina, li esegue con sudo,
# riporta i risultati in Download e cancella la cartella temporanea.
cd "$(dirname "$0")" || exit 1
SRC=collectors
REMOTE=''
TMP=$(mktemp -d /tmp/nis.XXXXXX) || exit 1
finish() {
  if [ -n "$REMOTE" ]; then
    "${SSH[@]}" "$DEST" "rm -rf '$REMOTE'" 2>/dev/null && echo "Cartella temporanea sulla macchina cancellata." ||
      echo "ATTENZIONE: cancellare a mano sulla macchina la cartella $REMOTE"
  fi
  [ -n "${DEST:-}" ] && "${SSH[@]}" -O exit "$DEST" 2>/dev/null
  rm -rf "$TMP"
  [ -t 0 ] && { echo; read -r -p "Premi Invio per chiudere."; }
}
trap finish EXIT
trap 'exit 130' INT TERM HUP
stop() { echo; echo "ERRORE: $*"; exit 1; }

echo "=== NIS Sentinel (autore: Giacomo Lensi): assessment di una macchina Ubuntu ==="
echo
# ultimo indirizzo e utente usati con successo (nessuna password): Invio per riusarli
LAST="$HOME/.nis-sentinel/assessment-vm-ultima.txt"
LIP=''; LUSR=''
[ -r "$LAST" ] && read -r LIP LUSR <"$LAST"
read -r -p "Indirizzo IP della macchina (sulla VM: hostname -I)${LIP:+ [$LIP]}: " IP
IP=${IP:-$LIP}
[[ $IP =~ ^(10\.[0-9]{1,3}|192\.168|172\.(1[6-9]|2[0-9]|3[01]))(\.[0-9]{1,3}){2}$ ]] || stop "serve un indirizzo IP privato, es. 192.168.64.5"
read -r -p "Utente Ubuntu${LUSR:+ [$LUSR]}: " USR
USR=${USR:-$LUSR}
[[ $USR =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || stop "nome utente non valido"
echo
echo "  1  Base: non installa nulla (circa un minuto)"
echo "  2  Completo: installa Lynis, rkhunter, chkrootkit e ClamAV (anche oltre un'ora)"
read -r -p "Scegli 1 o 2: " LEVEL
case $LEVEL in 1) ARG=--base ;; 2) ARG=--assess ;; *) stop "scelta non valida" ;; esac
read -r -p "La macchina e' mia, o ho l'autorizzazione scritta del proprietario. Scrivi SI: " OK
[ "$OK" = SI ] || stop "interrotto, nessuna operazione eseguita"

DEST="$USR@$IP"
# password prima della chiave: niente richiesta di passphrase se il server accetta la password
OPTS=(-o PreferredAuthentications=keyboard-interactive,password,publickey -o ControlMaster=auto -o "ControlPath=$TMP/s" -o ControlPersist=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 -o ServerAliveCountMax=10)
SSH=(ssh "${OPTS[@]}")
echo
echo "Collegamento. La prima volta conferma con yes, poi scrivi la password (non si vede mentre la digiti)."
REMOTE_DIR=$("${SSH[@]}" "$DEST" 'mktemp -d /tmp/nis-sentinel.XXXXXX') || { if nc -z -G 5 "$IP" 22 2>/dev/null; then stop "accesso rifiutato: controlla nome utente ($USR) e password (sulla VM: whoami)"; else stop "porta SSH chiusa. Sulla VM: sudo apt install openssh-server"; fi; }
[[ $REMOTE_DIR =~ ^/tmp/nis-sentinel\.[A-Za-z0-9]{6}$ ]] || stop "risposta inattesa dalla macchina"
REMOTE=$REMOTE_DIR
mkdir -p "$HOME/.nis-sentinel" && printf "%s %s\n" "$IP" "$USR" >"$LAST"
scp -q "${OPTS[@]}" "$SRC/install-tools-ubuntu.sh" "$SRC/collect-linux.sh" "$SRC/collect-tools-linux.sh" "$SRC/rapporto-txt.py" "$DEST:$REMOTE/" || stop "copia non riuscita"
echo "Ora Ubuntu puo' chiedere di nuovo la password, per sudo."
caffeinate -i "${SSH[@]}" -t "$DEST" "sudo sh '$REMOTE/install-tools-ubuntu.sh' $ARG" || echo "ATTENZIONE: l'esecuzione ha segnalato un errore."

OUT="$HOME/Downloads/Assessment-$IP-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
GOT=0
FILES="controlli.json rapporto.txt"
[ "$LEVEL" = 2 ] && FILES="controlli.json strumenti.json rapporto.txt"
for f in $FILES; do
  if scp -q "${OPTS[@]}" "$DEST:$REMOTE/$f" "$OUT/$f"; then GOT=1; else echo "ATTENZIONE: $f non prodotto"; fi
done
[ "$GOT" = 1 ] || { rmdir "$OUT"; stop "nessun risultato da riportare"; }
echo
echo "Risultati in: $OUT"
echo "In NIS Sentinel importa:"
[ -f "$OUT/controlli.json" ] && echo "  controlli.json -> Importa evidenze da un server"
[ -f "$OUT/strumenti.json" ] && echo "  strumenti.json -> Strumenti di audit Linux, parte B"
[ -f "$OUT/rapporto.txt" ] && echo "Rapporto leggibile: $OUT/rapporto.txt"
open "$OUT"
exit 0
