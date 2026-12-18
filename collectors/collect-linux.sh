#!/bin/sh
# NIS Sentinel ((c) 2026 Giacomo Lensi, tutti i diritti riservati, vedi LICENSE) - raccolta evidenze Linux (SOLA LETTURA)
#
# Cosa fa: esegue comandi di sistema in sola lettura e scrive UN file JSON con
# il loro output. Non installa nulla, non modifica configurazioni, non apre
# connessioni di rete, non lascia servizi o file oltre al JSON prodotto.
# Il file va consegnato all'auditor, che lo importa in NIS Sentinel.
#
# Uso:   sh collect-linux.sh [-o FILE.json] [-b MARCATORE_BACKUP]
#   -o   file di output (predefinito: ./nis-sentinel-evidence-<host>-<data>.json)
#   -b   file aggiornato dal software di backup a ogni esito positivo (facoltativo)
#
# Eseguire come root (sudo) per evidenze complete: senza privilegi alcuni
# controlli (firewall, SSH) risulteranno "non verificabili", non "conformi".
# Ogni comando eseguito è elencato sotto, riga per riga: leggerlo prima dell'uso.

set -u
COLLECTOR_VERSION=10
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
umask 077

OUT=''
BACKUP_MARKER=''
while getopts 'o:b:h' opt; do
  case $opt in
    o) OUT=$OPTARG ;;
    b) BACKUP_MARKER=$OPTARG ;;
    *) sed -n '2,18p' "$0"; exit 2 ;;
  esac
done

HOST=$(hostname 2>/dev/null || echo host)
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
[ -n "$OUT" ] || OUT="./nis-sentinel-evidence-$(echo "$HOST" | tr -c 'A-Za-z0-9._-' '_')-$STAMP.json"

TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT INT TERM
TAB=$(printf '\t')
CR=$(printf '\r')
if command -v timeout >/dev/null 2>&1; then TO='timeout 60'; else TO=''; fi

# stdin -> stringa JSON (max 40000 byte, caratteri di controllo rimossi)
json_str() {
  tr -d '\000-\010\013\014\016-\037' | head -c 40000 |
    sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e "s/$TAB/\\\\t/g" -e "s/$CR/\\\\r/g" |
    awk 'BEGIN { ORS = ""; print "\"" } NR > 1 { print "\\n" } { print } END { print "\"" }'
}

FIRST=1
item() {
  _key=$1; shift
  # shellcheck disable=SC2086
  $TO "$@" >"$TMP/out" 2>&1 </dev/null
  _rc=$?
  if [ "$FIRST" = 1 ]; then FIRST=0; else printf ',\n' >>"$TMP/items"; fi
  printf '    "%s": {"rc": %d, "output": ' "$_key" "$_rc" >>"$TMP/items"
  json_str <"$TMP/out" >>"$TMP/items"
  printf '}' >>"$TMP/items"
}

echo "NIS Sentinel: raccolta evidenze in sola lettura su $HOST ..." >&2

# --- Inventario
item hostname          sh -c 'hostnamectl --static 2>/dev/null || hostname'
item os_release        cat /etc/os-release
item kernel            uname -srm
item interfaces        ip -brief address
item routes            ip route
# --- Aggiornamenti (simulazione: -s non installa nulla; -C usa solo la cache)
item apt_upgrade       apt-get -s -o Debug::NoLocking=1 upgrade
item dnf_security      dnf -q -C updateinfo list --security
# --- Firewall
item ufw_status        ufw status verbose
item nft_ruleset       nft list ruleset
item iptables_rules    iptables -S
# --- Servizi in ascolto
item listening         ss -lntup
# --- Account privilegiati
item uid0_accounts     awk -F: '$3 == 0 { print $1 }' /etc/passwd
item admin_groups      getent group sudo wheel admin
item sudoers_d         ls -1 /etc/sudoers.d
# --- SSH
item sshd_present      sh -c 'test -e /etc/ssh/sshd_config && echo present || echo absent'
item sshd_effective    sshd -T
# --- Logging
item journald_active   systemctl is-active systemd-journald
item journal_persistent sh -c 'test -d /var/log/journal && echo yes || echo no'
item rsyslog_active    systemctl is-active rsyslog
# --- Tempo
item ntp_synchronized  timedatectl show --property=NTPSynchronized --value
# --- Disco e cifratura
item disk_root         df -P /
item block_devices     lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT
# --- Software e servizi
item running_services  systemctl list-units --type=service --state=running --no-pager --no-legend
item packages          sh -c 'dpkg-query -W -f="\${binary:Package}\t\${Version}\n" 2>/dev/null || rpm -qa'
item samba_config      testparm -s
# --- Attivita' pianificate (backup e scansioni): cron e timer systemd
item cron_system       sh -c 'cat /etc/crontab; for f in /etc/cron.d/*; do [ -f "$f" ] && { echo "## $f"; cat "$f"; }; done; exit 0'
item cron_periodic     sh -c 'for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do [ -d "$d" ] && for f in "$d"/*; do [ -f "$f" ] && echo "$f"; done; done; exit 0'
item cron_users        sh -c 'for d in /var/spool/cron/crontabs /var/spool/cron; do [ -d "$d" ] || continue; [ -r "$d" ] && [ -x "$d" ] || exit 1; for f in "$d"/*; do [ -f "$f" ] || continue; [ -r "$f" ] || exit 1; echo "## $f"; cat "$f"; done; done; exit 0'
item systemd_timers    systemctl list-timers --all --no-pager --no-legend
item timer_units       sh -c 'L=$(systemctl list-unit-files --type=timer --no-legend --no-pager) || exit 1; echo "$L" | while read -r u _; do [ -n "$u" ] || continue; systemctl cat --no-pager "$u"; s=$(systemctl show -p Unit --value "$u"); [ -n "$s" ] && systemctl show -p Id -p ExecStart --no-pager "$s"; done; exit 0'
item rkhunter_default  cat /etc/default/rkhunter
item chkrootkit_conf   sh -c 'cat /etc/chkrootkit/chkrootkit.conf 2>/dev/null || cat /etc/chkrootkit.conf'
item auto_upgrades     sh -c 'cat /etc/apt/apt.conf.d/20auto-upgrades /etc/apt/apt.conf.d/50unattended-upgrades 2>/dev/null || cat /etc/dnf/automatic.conf'
# --- Segmentazione di rete vista dal server
item links_detail      ip -d link show
item ip_forward        sysctl -n net.ipv4.ip_forward
item ip_rules          ip rule show
item bridge_vlans      bridge vlan show
# --- Proxmox VE (solo se presente)
item pve_version       pveversion
item pve_jobs          sh -c 'cat /etc/pve/jobs.cfg 2>/dev/null; cat /etc/pve/vzdump.cron 2>/dev/null; test -e /etc/pve/jobs.cfg -o -e /etc/pve/vzdump.cron'
item pve_firewall      pve-firewall status
item pve_cluster_fw    cat /etc/pve/firewall/cluster.fw
item pve_guests        sh -c 'qm list; pct list'
# --- Backup: esito, destinazione, verifica, conservazione (v3)
# Solo lettura. Le righe di configurazione con password, chiavi o token vengono oscurate
# prima di uscire dalla macchina. I repository restic/borg NON vengono aperti.
BKRE='backup|restic|borg|kopia|rsnapshot|duplicity|duplicati|rclone|timeshift|btrbk|syncoid|sanoid|urbackup|bacula|bareos|veeam|proxmox-backup|vzdump|rdiff'
REDACT='{ gsub(/:\/\/[^\/@ \t]+@/, "://[OSCURATO]@"); l = tolower($0); if (match(l, /(pass|secret|token|credential|api[_-]?key|access[_-]?key|private[_-]?key)[a-z_]*[ \t]*[=:]/)) print substr($0, 1, RSTART + RLENGTH - 1) " [OSCURATO]"; else print }'
item backup_units      sh -c 'L=$(systemctl list-unit-files --type=service --no-legend --no-pager) || exit 1; echo "$L" | cut -d" " -f1 | grep -iE "$1" | grep -v "@\.service$" | while read -r u; do systemctl show --no-pager -p Id -p Result -p ExecMainStatus -p ExecMainStartTimestamp -p ExecMainExitTimestamp "$u"; echo; done; exit 0' sh "$BKRE"
item backup_journal    sh -c 'systemctl list-unit-files --type=service --no-legend --no-pager | cut -d" " -f1 | grep -iE "$1" | grep -v "@\.service$" | while read -r u; do echo "## $u"; journalctl -u "$u" --since "-21 days" -o short-iso --no-pager -q 2>/dev/null | tail -n 25; done; exit 0' sh "$BKRE"
item backup_config     sh -c 'for f in /etc/borgmatic/config.yaml /etc/borgmatic.d/*.yaml /etc/borgmatic.d/*.yml /etc/rsnapshot.conf /etc/default/restic* /etc/restic/* /etc/timeshift/timeshift.json /etc/timeshift.json /etc/btrbk/btrbk.conf /etc/sanoid/sanoid.conf /etc/kopia/*; do [ -f "$f" ] || continue; echo "## $f"; grep -iE "repositor|repo|location|path|target|destination|snapshot_root|backup[[:space:]]|keep|retain|retention|prune|check|consistency|encrypt|compression|schedule|device" "$f" | awk "$1" | head -n 60; done; systemctl list-unit-files --type=service --no-legend --no-pager | cut -d" " -f1 | grep -iE "$2" | grep -v "@\.service$" | while read -r u; do echo "## unit $u"; systemctl cat --no-pager "$u" 2>/dev/null | grep -E "^(ExecStart|ExecStartPre|Environment|EnvironmentFile)=" | awk "$1"; done; exit 0' sh "$REDACT" "$BKRE"
item backup_snapshots  sh -c 'command -v timeshift >/dev/null && timeshift --list 2>/dev/null | head -n 40; command -v snapper >/dev/null && snapper list 2>/dev/null | tail -n 15; exit 0'
item mounts            findmnt -rn -o TARGET,SOURCE,FSTYPE
item pve_storage       cat /etc/pve/storage.cfg
item pve_backup_tasks  sh -c 'command -v pvesh >/dev/null || exit 127; pvesh get "/nodes/$(hostname)/tasks" --typefilter vzdump --limit 40 --output-format json | perl -MJSON::PP -e '"'"'my $d=decode_json(join "",<STDIN>); printf "%s\t%s\t%s\t%s\n", $_->{starttime}//"", $_->{endtime}//"", $_->{status}//"in corso", $_->{id}//"" for @$d'"'"''
item pve_backup_content sh -c 'command -v pvesm >/dev/null || exit 127; N=$(hostname); pvesm status --content backup 2>/dev/null | awk "NR>1 {print \$1}" | while read -r s; do pvesh get "/nodes/$N/storage/$s/content" --content backup --output-format json 2>/dev/null | perl -MJSON::PP -e '"'"'my $s=shift; my $d=decode_json(join "",<STDIN>); printf "%s\t%s\t%s\t%s\t%s\n", $s, $_->{ctime}//"", $_->{vmid}//"", ($_->{verification} ? $_->{verification}{state} : "-"), ($_->{encrypted} ? "cifrato" : "-") for grep { defined } (sort { ($b->{ctime}//0) <=> ($a->{ctime}//0) } @$d)[0..59]'"'"' "$s"; done; exit 0'
item pbs_jobs          sh -c 'command -v proxmox-backup-manager >/dev/null || exit 127; for k in datastore verify-job sync-job prune-job; do echo "## $k"; proxmox-backup-manager $k list --output-format json-pretty 2>/dev/null | head -c 6000; done'
# --- Protezione delle copie (v10), solo sul server che RICEVE i backup: comando forzato delle chiavi SSH
# (mai le chiavi), opzioni di rest-server, ruoli di Proxmox Backup Server
item backup_server     sh -c 'getent passwd | cut -d: -f1,6 | while IFS=: read -r u h; do for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do [ -r "$f" ] || continue; grep -v "^[[:space:]]*#" "$f" | grep -o "command=\"[^\"]*\"" | grep -iE "borg|restic|rsync|rrsync|kopia" | sed "s/^/authkey $u /"; done; done; systemctl list-unit-files --type=service --no-legend --no-pager 2>/dev/null | cut -d" " -f1 | grep -i "rest-server" | while read -r u; do echo "restserver $u $(systemctl cat --no-pager "$u" 2>/dev/null | grep "^ExecStart=" | head -n 1)"; done; if command -v proxmox-backup-manager >/dev/null; then echo "## pbs-acl"; proxmox-backup-manager acl list --output-format json 2>/dev/null | head -c 6000; echo; fi; exit 0'
# --- Autorizzazioni: account, gruppi, regole sudo, permessi delle condivisioni
# (solo nome, UID, gruppo e shell: niente nomi completi, cartelle home o hash delle password)
item accounts          sh -c 'getent passwd | awk -F: "{ print \$1 \":\" \$3 \":\" \$4 \":\" \$7 }"'
item account_status    passwd -S -a
item last_logins       sh -c 'if command -v lastlog2 >/dev/null; then lastlog2; elif command -v lastlog >/dev/null; then lastlog; elif command -v wtmpdb >/dev/null; then echo "## last"; wtmpdb last -F; elif command -v last >/dev/null; then echo "## last"; last -F -w; elif command -v journalctl >/dev/null; then echo "## journal"; journalctl -q --no-pager -o short-iso SYSLOG_IDENTIFIER=sshd-session SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=login 2>/dev/null | awk "/Accepted /{for(i=1;i<NF;i++) if(\$i==\"for\"){u=\$(i+1);break}; t[u]=\$1} /session opened for user /{for(i=1;i<NF;i++) if(\$i==\"user\"){u=\$(i+1);sub(/\(.*/,\"\",u);break}; t[u]=\$1} END{for(u in t) print t[u], u}"; o=$(journalctl -q -o short-iso --no-pager 2>/dev/null | head -n 1 | cut -d" " -f1); echo "## oldest ${o:-?}"; else exit 127; fi'
item groups_all        getent group
item sudoers           sh -c 'for f in /etc/sudoers /etc/sudoers.d/*; do [ -f "$f" ] || continue; [ -r "$f" ] || exit 1; echo "## $f"; grep -Ev "^[[:space:]]*(#|$)" "$f" | grep -v "^[[:space:]]*Defaults"; done; exit 0'
item share_perms       sh -c 'command -v testparm >/dev/null || exit 127; testparm -s 2>/dev/null | awk -F" = " "/^[[:space:]]*path = /{ print \$2 }" | sort -u | while read -r d; do [ -e "$d" ] || continue; echo "## $d"; stat -c "%A %U %G" "$d"; command -v getfacl >/dev/null && getfacl -cp "$d" 2>/dev/null | grep -v "^$"; done; exit 0'
item nfs_exports       sh -c 'cat /etc/exports /etc/exports.d/*.exports 2>/dev/null | grep -Ev "^[[:space:]]*(#|$)"; exit 0'
# --- Politica password, blocco account e MFA (v5): solo file di configurazione.
# Nessun hash e nessun segreto: dei file MFA degli utenti si controlla solo l'esistenza.
item login_defs        sh -c 'test -r /etc/login.defs || exit 1; grep -E "^[[:space:]]*(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE|PASS_MIN_LEN|ENCRYPT_METHOD|LOGIN_RETRIES)[[:space:]]" /etc/login.defs; exit 0'
item pam_config        sh -c 'test -d /etc/pam.d || exit 127; for n in common-auth common-password common-account sshd login sudo su system-auth password-auth; do f=/etc/pam.d/$n; [ -f "$f" ] || continue; [ -r "$f" ] || exit 1; echo "## $f"; grep -Ev "^[[:space:]]*(#|$)" "$f"; done; exit 0'
item pwquality_conf    sh -c 'for f in /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf /etc/security/faillock.conf /etc/security/pwhistory.conf; do [ -f "$f" ] || continue; echo "## $f"; grep -Ev "^[[:space:]]*(#|$)" "$f"; done; exit 0'
item mfa_enrolled      sh -c 'command -v getent >/dev/null || exit 127; getent passwd | while IFS=: read -r u _ _ _ _ h _; do [ -n "$h" ] && [ "$h" != / ] || continue; [ -e "$h/.google_authenticator" ] && echo "totp $u"; [ -e "$h/.config/Yubico/u2f_keys" ] && echo "u2f $u"; done; [ -e /etc/u2f_mappings ] && echo "u2f-centrale /etc/u2f_mappings"; exit 0'
# --- Ciclo di vita e patch (v6): eta' della cache dei pacchetti, riavvio richiesto, kernel installati, Ubuntu Pro
item pkg_cache_age     sh -c 't=$(stat -c %Y /var/lib/apt/lists/*Release /var/cache/dnf/*.solv /var/cache/yum/*/*/repomd.xml 2>/dev/null | sort -n | tail -n 1); [ -n "$t" ] || exit 1; echo "$t $(date +%s)"'
item reboot_required   sh -c 'if [ -e /var/run/reboot-required ]; then echo "richiesto $(stat -c %Y /var/run/reboot-required) $(date +%s)"; sort -u /var/run/reboot-required.pkgs 2>/dev/null | head -n 30; elif command -v needs-restarting >/dev/null; then needs-restarting -r >/dev/null 2>&1; if [ $? = 1 ]; then echo "richiesto - -"; else echo no; fi; else echo no; fi'
item kernels_installed sh -c 'ls -1 /boot 2>/dev/null | sed -n "s/^vmlinuz-//p"'
item pro_status        sh -c 'command -v pro >/dev/null || exit 127; pro status --format json'
# --- Registrazione e rilevamento (v7): audit, inoltro e conservazione dei log, integrita' dei file
item auditd_active     systemctl is-active auditd
item audit_rules       auditctl -l
item auditd_conf       sh -c 'test -r /etc/audit/auditd.conf || exit 127; grep -E "^[[:space:]]*(max_log_file|num_logs|max_log_file_action|space_left_action|admin_space_left_action|disk_full_action|log_format)[[:space:]]*=" /etc/audit/auditd.conf; exit 0'
item log_forwarding    sh -c 'for f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/syslog-ng/syslog-ng.conf /etc/syslog-ng/conf.d/*.conf /etc/systemd/journal-upload.conf /etc/systemd/journal-upload.conf.d/*.conf; do [ -f "$f" ] || continue; L=$(grep -Ev "^[[:space:]]*(#|$)" "$f" | grep -iE "@|omfwd|omrelp|omelasticsearch|omkafka|omhttp|target|destination|network\(|tcp\(|udp\(|syslog\(|URL=" | awk "$1" | head -n 40); [ -n "$L" ] && { echo "## $f"; echo "$L"; }; done; echo "## journal-upload $(systemctl is-active systemd-journal-upload 2>/dev/null)"; exit 0' sh "$REDACT"
item journald_conf     sh -c 'for f in /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf /usr/lib/systemd/journald.conf.d/*.conf; do [ -f "$f" ] || continue; L=$(grep -E "^[[:space:]]*(Storage|SystemMaxUse|SystemKeepFree|MaxRetentionSec|MaxFileSec|ForwardToSyslog|Seal)=" "$f"); [ -n "$L" ] && { echo "## $f"; echo "$L"; }; done; exit 0'
item log_age           sh -c 'echo "now $(date +%s)"; o=$(journalctl -q -o short-unix --no-pager 2>/dev/null | head -n 1 | cut -d" " -f1); echo "journal ${o:-?}"; journalctl --disk-usage 2>/dev/null | tail -n 1; for f in /var/log/syslog* /var/log/messages* /var/log/auth.log* /var/log/secure*; do [ -e "$f" ] && stat -c "file %Y %n" "$f"; done; exit 0'
item logrotate_conf    sh -c 'for f in /etc/logrotate.conf /etc/logrotate.d/rsyslog /etc/logrotate.d/syslog /etc/logrotate.d/syslog-ng; do [ -f "$f" ] || continue; echo "## $f"; grep -Ev "^[[:space:]]*(#|$)" "$f" | grep -Ev "postrotate|endscript|invoke-rc|reload|kill|rsyslog-rotate" | head -n 40; done; exit 0'
item fim_status        sh -c 'echo "now $(date +%s)"; if command -v aide >/dev/null; then echo "## aide"; for f in /var/lib/aide/aide.db /var/lib/aide/aide.db.gz /var/lib/aide/aide.db.new /var/lib/aide/aide.db.new.gz; do [ -e "$f" ] && stat -c "db %Y %n" "$f"; done; for f in /var/log/aide/aide.log*; do [ -e "$f" ] && stat -c "log %Y %n" "$f"; done; ls /etc/cron.daily /etc/cron.weekly 2>/dev/null | grep -i aide | sed "s/^/cron /"; systemctl list-timers --all --no-legend --no-pager 2>/dev/null | grep -i aide | sed "s/^/timer /"; fi; if command -v tripwire >/dev/null; then echo "## tripwire"; ls /var/lib/tripwire 2>/dev/null | sed "s/^/db /"; fi; if [ -f /var/ossec/etc/ossec.conf ]; then echo "## wazuh"; sed -n "/<syscheck>/,/<\/syscheck>/p" /var/ossec/etc/ossec.conf | grep -E "<disabled>|<frequency>|<directories" | head -n 20; fi; command -v samhain >/dev/null && echo "## samhain"; exit 0'
# --- Hardening (v8): parametri del kernel, AppArmor/SELinux, opzioni di montaggio, permessi, programmi SUID
item sysctl_hardening  sysctl -e kernel.randomize_va_space kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope kernel.unprivileged_bpf_disabled kernel.sysrq kernel.kexec_load_disabled fs.protected_hardlinks fs.protected_symlinks fs.protected_fifos fs.protected_regular fs.suid_dumpable net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects net.ipv4.conf.all.secure_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.accept_source_route net.ipv4.conf.all.rp_filter net.ipv4.conf.all.log_martians net.ipv4.tcp_syncookies net.ipv4.icmp_echo_ignore_broadcasts net.ipv6.conf.all.accept_redirects net.ipv6.conf.all.accept_source_route
item mac_status        sh -c 'if command -v aa-status >/dev/null; then echo "## apparmor"; aa-status 2>&1 | grep -E "module is loaded|not loaded|profiles are|processes are|processes have|not enabled|need root"; fi; if command -v getenforce >/dev/null; then echo "## selinux $(getenforce 2>/dev/null)"; fi; [ -r /sys/module/apparmor/parameters/enabled ] && echo "apparmor-kernel $(cat /sys/module/apparmor/parameters/enabled)"; exit 0'
item mount_options     sh -c 'for m in /tmp /var/tmp /dev/shm /home /var /var/log /var/log/audit; do findmnt -rn -o TARGET,FSTYPE,OPTIONS --mountpoint "$m"; done; exit 0'
item file_perms        sh -c 'for f in /etc/passwd /etc/shadow /etc/gshadow /etc/group /etc/sudoers /etc/ssh/sshd_config /etc/crontab /boot/grub/grub.cfg /boot/grub2/grub.cfg; do [ -e "$f" ] && stat -c "%a %U %G %n" "$f"; done; exit 0'
item world_writable    sh -c 'find /etc /usr /opt /srv /boot /var/www /root -xdev \( -type f -perm -0002 -o -type d -perm -0002 ! -perm -1000 \) -exec stat -c "%a %U %F %n" {} + 2>/dev/null | head -n 60; exit 0'
item suid_files        sh -c 'find /usr /bin /sbin /opt /srv /home /tmp /var/tmp /dev/shm /etc /var/www -xdev -type f \( -perm -4000 -o -perm -2000 \) -exec stat -c "%a %U %n" {} + 2>/dev/null | head -n 200; exit 0'
item boot_password     sh -c 'grep -sl "password_pbkdf2" /boot/grub/grub.cfg /boot/grub2/grub.cfg /etc/grub.d/* /boot/grub2/user.cfg; exit 0'
# --- Backup (solo se indicato con -b)
if [ -n "$BACKUP_MARKER" ]; then
  item backup_marker   sh -c 'printf "%s %s\n" "$(stat -c %Y "$1")" "$(date +%s)"' sh "$BACKUP_MARKER"
fi

if [ "$(id -u)" = 0 ]; then ADMIN=true; else ADMIN=false; fi
{
  printf '{\n  "schema": "nis-sentinel-evidence/1",\n'
  printf '  "collector": {"name": "collect-linux.sh", "version": "%s"},\n' "$COLLECTOR_VERSION"
  printf '  "platform": "linux",\n'
  printf '  "collected_at": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '  "host": {"hostname": '; printf '%s' "$HOST" | json_str; printf '},\n'
  printf '  "is_admin": %s,\n' "$ADMIN"
  printf '  "items": {\n'
  cat "$TMP/items"
  printf '\n  }\n}\n'
} >"$OUT" || exit 1

echo "Evidenze salvate in: $OUT" >&2
if command -v sha256sum >/dev/null 2>&1; then sha256sum "$OUT" >&2; fi
[ "$ADMIN" = true ] || echo "Nota: eseguito senza root, alcune evidenze risulteranno non verificabili." >&2
