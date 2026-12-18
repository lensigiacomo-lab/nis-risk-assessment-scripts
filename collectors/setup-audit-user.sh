#!/bin/sh
# NIS Sentinel ((c) 2026 Giacomo Lensi, tutti i diritti riservati, vedi LICENSE) - prepara una macchina Linux PROPRIA per le scansioni via SSH
#
# Da eseguire UNA volta come root sulla macchina da analizzare. Crea:
#   - l'utente "nisaudit", senza password
#   - /usr/local/sbin/nis-sentinel-collect-tools (copia dello script, di root)
#   - una regola sudo che consente SOLO quello script, senza argomenti
#   - la chiave pubblica indicata, vincolata a quell'unico comando
# La chiave non permette shell, inoltri di porte o altri comandi.
#
# Uso:      sudo sh setup-audit-user.sh CHIAVE.pub
# Rimozione: sudo sh setup-audit-user.sh --remove
# collect-tools-linux.sh deve trovarsi nella stessa cartella.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
U=nisaudit
BIN=/usr/local/sbin/nis-sentinel-collect-tools
SUDOERS=/etc/sudoers.d/nis-sentinel-audit
[ "$(id -u)" = 0 ] || { echo "Eseguire con sudo." >&2; exit 1; }

if [ "${1:-}" = --remove ]; then
  rm -f "$SUDOERS" "$BIN"
  # Si rimuove solo l'utente creato da questo script.
  if [ "$(getent passwd $U | cut -d: -f5)" = "NIS Sentinel audit" ]; then userdel -r $U; fi
  echo "Utente di audit, script e regola sudo rimossi."; exit 0
fi

KEYFILE=${1:-}
SRC=$(dirname "$0")/collect-tools-linux.sh
[ -r "$KEYFILE" ] && [ -r "$SRC" ] || { sed -n '2,16p' "$0" >&2; exit 2; }
KEY=$(grep -E '^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp[0-9]+|ssh-rsa) [A-Za-z0-9+/=]+' "$KEYFILE" | head -n 1 | cut -d' ' -f1,2)
[ -n "$KEY" ] || { echo "Chiave pubblica non valida: serve il file .pub" >&2; exit 2; }
command -v visudo >/dev/null || { echo "sudo non installato." >&2; exit 1; }

if getent passwd $U >/dev/null; then
  [ "$(getent passwd $U | cut -d: -f5)" = "NIS Sentinel audit" ] || { echo "Esiste gia' un utente $U non creato da questo script." >&2; exit 1; }
else
  useradd --create-home --shell /bin/sh --comment "NIS Sentinel audit" $U
fi
usermod -p '*' $U
install -o root -g root -m 0755 "$SRC" "$BIN"

NEW=$(mktemp)
trap 'rm -f "$NEW"' EXIT
printf '%s ALL=(root) NOPASSWD: %s ""\n' $U "$BIN" >"$NEW"
visudo -cf "$NEW" >/dev/null
install -o root -g root -m 0440 "$NEW" "$SUDOERS"

H=$(getent passwd $U | cut -d: -f6)
install -d -o root -g root -m 0755 "$H/.ssh"
printf 'restrict,command="sudo -n %s" %s nis-sentinel\n' "$BIN" "$KEY" >"$H/.ssh/authorized_keys"
chown root:root "$H/.ssh/authorized_keys"
chmod 0644 "$H/.ssh/authorized_keys"
echo "Pronto. In NIS Sentinel: utente $U, host $(hostname -I 2>/dev/null | cut -d' ' -f1)"
