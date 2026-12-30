#!/usr/bin/env bash
# SSH Afrika UDP Custom: inspect or renew the native server certificate.
# No account, firewall, gateway or SSH configuration is modified.
set -Eeuo pipefail
umask 077
die(){ printf 'ERREUR : %s\n' "$*" >&2; exit 1; }
[[ $# -le 1 ]] || die "Usage : bash renew-cert.sh [--check|--renew]"
action=${1:---check}
[[ "$action" == --check || "$action" == --renew ]] || die "Usage : bash renew-cert.sh [--check|--renew]"
[[ $EUID -eq 0 ]] || die "Exécutez en root."
conf=/etc/ssh-afrika-udp-native
service=ssh-afrika-udp-native.service
for f in host port fingerprint server/cert.pem server/key.pem; do
    [[ -f "$conf/$f" && ! -L "$conf/$f" ]] || die "Installation native absente ou fichier inattendu : $f."
done
[[ ! -L "$conf" && ! -L "$conf/server" ]] || die "Répertoire inattendu."
fingerprint(){ openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr '[:upper:]' '[:lower:]'; }
old_pin=$(fingerprint "$conf/server/cert.pem")
[[ "$old_pin" =~ ^[0-9a-f]{64}$ ]] || die "Certificat invalide."
echo "===== CERTIFICAT ACTUEL ====="
openssl x509 -in "$conf/server/cert.pem" -noout -dates
echo "Empreinte TLS : $old_pin"
if openssl x509 -in "$conf/server/cert.pem" -checkend 2592000 -noout >/dev/null 2>&1; then
    echo "Validité restante : plus de 30 jours."
elif openssl x509 -in "$conf/server/cert.pem" -checkend 0 -noout >/dev/null 2>&1; then
    echo "Validité restante : moins de 30 jours."
else
    echo "Le certificat a expiré."
fi
[[ "$action" == --renew ]] || exit 0
[[ "$old_pin" == "$(cat "$conf/fingerprint")" ]] || die "Empreinte locale incohérente : aucun renouvellement."
[[ "$(systemctl is-active "$service" || true)" == active ]] || die "Service inactif : vérifiez-le avant de renouveler."
host=$(cat "$conf/host")
port=$(cat "$conf/port")
san=$(python3 - "$host" <<'PY'
import ipaddress,re,sys
h=sys.argv[1]
try:
    p=ipaddress.IPv4Address(h)
    print("IP:"+str(p))
except ValueError:
    if not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,62}",h):
        sys.exit("Hôte invalide")
    print("DNS:"+h.lower())
PY
) || die "Adresse serveur invalide."
[[ "$port" =~ ^[0-9]{1,5}$ ]] && ((10#$port>=1 && 10#$port<=65535)) || die "Port invalide."
echo "Le nouveau certificat sera valable 3650 jours (environ 10 ans) et aura une nouvelle empreinte. Les utilisateurs devront importer la nouvelle configuration."
echo "Le redémarrage interrompra momentanément les connexions UDP."
[[ -t 0 ]] || die "Une session SSH interactive est obligatoire."
read -r -p "Confirmer le renouvellement (oui/non) : " answer
[[ "$answer" == oui ]] || { echo "Annulé."; exit 0; }
command -v flock >/dev/null || die "flock est requis."
exec 9>"$conf/.renew-cert.lock"
flock -n 9 || die "Un renouvellement est déjà en cours."
[[ "$(fingerprint "$conf/server/cert.pem")" == "$old_pin" && "$(cat "$conf/fingerprint")" == "$old_pin" ]] || die "Certificat changé entre-temps."
work=$(mktemp -d "$conf/.renew.XXXXXXXX")
changed=0
backup=""
cleanup(){
    local rc=$?
    trap - EXIT
    if (( rc != 0 && changed )); then
        echo "Échec : restauration du certificat précédent." >&2
        local ok=1
        cp -a "$backup/cert.pem" "$work/old-cert.pem" && mv -f "$work/old-cert.pem" "$conf/server/cert.pem" || ok=0
        cp -a "$backup/key.pem" "$work/old-key.pem" && mv -f "$work/old-key.pem" "$conf/server/key.pem" || ok=0
        cp -a "$backup/fingerprint" "$work/old-fingerprint" && mv -f "$work/old-fingerprint" "$conf/fingerprint" || ok=0
        if ((ok)); then
            systemctl restart "$service" && systemctl is-active --quiet "$service" || ok=0
        fi
        if (( ! ok )); then echo "Restauration incomplète : sauvegarde conservée dans $backup" >&2; fi
    fi
    rm -rf -- "$work"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$work/renew.cnf" <<CNF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = SSH Afrika UDP
[server_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = $san
CNF
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
    -config "$work/renew.cnf" -extensions server_ext \
    -keyout "$work/key.pem" -out "$work/cert.pem"
openssl x509 -in "$work/cert.pem" -noout -checkend 2592000 >/dev/null
# Confirm key and certificate agree before touching the live files.
openssl pkey -in "$work/key.pem" -pubout -out "$work/key.pub"
openssl x509 -in "$work/cert.pem" -pubkey -noout > "$work/cert.pub"
cmp -s "$work/key.pub" "$work/cert.pub" || die "Clé et certificat incompatibles."
case "$san" in
  IP:*) openssl verify -purpose sslserver -CAfile "$work/cert.pem" -verify_ip "$host" "$work/cert.pem" ;;
  DNS:*) openssl verify -purpose sslserver -CAfile "$work/cert.pem" -verify_hostname "$host" "$work/cert.pem" ;;
esac
new_pin=$(fingerprint "$work/cert.pem")
[[ "$new_pin" =~ ^[0-9a-f]{64}$ && "$new_pin" != "$old_pin" ]] || die "Nouvelle empreinte invalide."
printf '%s\n' "$new_pin" > "$work/fingerprint"
chown --reference="$conf/server/key.pem" "$work/key.pem"
chmod --reference="$conf/server/key.pem" "$work/key.pem"
chown --reference="$conf/server/cert.pem" "$work/cert.pem"
chmod --reference="$conf/server/cert.pem" "$work/cert.pem"
chown --reference="$conf/fingerprint" "$work/fingerprint"
chmod --reference="$conf/fingerprint" "$work/fingerprint"
backup=$(mktemp -d "$conf/cert-backup-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXXXX")
cp -a "$conf/server/cert.pem" "$conf/server/key.pem" "$conf/fingerprint" "$backup/"
# The running engine holds its old TLS cert in memory; swap files then restart it.
changed=1
mv -f "$work/key.pem" "$conf/server/key.pem"
mv -f "$work/cert.pem" "$conf/server/cert.pem"
mv -f "$work/fingerprint" "$conf/fingerprint"
systemctl restart "$service"
sleep 2
systemctl is-active --quiet "$service" || die "Le service ne redémarre pas."
changed=0
echo "===== CERTIFICAT RENOUVELÉ (3650 JOURS) ====="
openssl x509 -in "$conf/server/cert.pem" -noout -dates
echo "Nouvelle empreinte TLS : $new_pin"
echo "Sauvegarde privée : $backup"
echo "Adresse : $host:$port~$new_pin"
echo "Régénérez les configurations depuis udp-afrika (option 2), puis testez Android."
