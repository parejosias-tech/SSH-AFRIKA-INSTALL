#!/usr/bin/env bash
# SSH Afrika UDP Custom v5 - certificat privé de 3650 jours + menu.
set -Eeuo pipefail
umask 077
die(){ printf 'ERREUR : %s\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "Lancez cette commande en root."
work=$(mktemp -d /tmp/ssh-afrika-udp-v5.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cat > "$work/server.sh" <<'SSH_AFRIKA_SERVER_V2_PAYLOAD'
#!/usr/bin/env bash
# SSH Afrika UDP Custom - installation autonome, sans APK ni autre fichier.
set -Eeuo pipefail
umask 077
die(){ echo "ERREUR : $*" >&2; exit 1; }
usage(){
 cat <<'EOF'
Installation autonome v2 (root, Ubuntu/Debian systemd, SSH actif, accès Internet).
  bash install-ssh-afrika-udp-complet-v2.sh
  bash install-ssh-afrika-udp-complet-v2.sh --host 203.0.113.1 --port 8443 --max-sessions 256
Options:
  --host IP/DNS            Adresse publique certifiée (auto par défaut)
  --port PORT              Port interne UDP (8443 par défaut)
  --ssh-port PORT          Port SSH TCP local (22 par défaut)
  --max-sessions N         Capacité QUIC; automatique selon RAM par défaut
  --ip-rate N              Nouvelles connexions QUIC/min/IP (240 par défaut)
  --exclude LISTE          Ports UDP supplémentaires à préserver, p.ex. 1194,51820
  --single-port            Ne pas rediriger la plage UDP
Aucun compte SSH créé, aucun service TCP modifié.
Les ports UDP existants et certains ports d'infrastructure sont préservés.
EOF
}
HOST=""; PORT=8443; SSH_PORT=22; MAX_SESSIONS=""; IP_RATE=240; EXTRA_EXCLUDE=""; ALL_PORTS=1
while (($#)); do
 case "$1" in
 --host) HOST="${2:?Hôte requis}"; shift 2 ;;
 --port) PORT="${2:?Port requis}"; shift 2 ;;
 --ssh-port) SSH_PORT="${2:?Port SSH requis}"; shift 2 ;;
 --max-sessions) MAX_SESSIONS="${2:?Capacité requise}"; shift 2 ;;
 --ip-rate) IP_RATE="${2:?Fréquence requise}"; shift 2 ;;
 --exclude) EXTRA_EXCLUDE="${2:?Liste requise}"; shift 2 ;;
 --single-port) ALL_PORTS=0; shift ;;
 --help|-h) usage; exit 0 ;;
 *) usage >&2; exit 2 ;;
 esac
done
[[ $EUID == 0 ]] || die "Lancer en root."
[[ -d /run/systemd/system ]] || die "Linux systemd requis."
[[ -r /etc/os-release ]] || die "Distribution inconnue."
source /etc/os-release
[[ "${ID:-}" == ubuntu || "${ID:-}" == debian ]] || die "Ce script prend en charge Ubuntu et Debian."
case "$(uname -m)" in x86_64) GOARCH=amd64;; aarch64|arm64) GOARCH=arm64;; *) die "Architecture non prise en charge.";; esac
for n in PORT SSH_PORT; do
 val=${!n}; [[ "$val" =~ ^[0-9]{1,5}$ ]] || die "Port invalide."
 val=$((10#$val)); ((val>=1&&val<=65535)) || die "Port invalide."
 printf -v "$n" '%s' "$val"
done
case "$PORT" in 53|67|68|123|546|547|5353|5355) die "Port interne réservé à l'infrastructure.";; esac
[[ "$IP_RATE" =~ ^[1-9][0-9]{0,6}$ ]] || die "Limite de fréquence invalide."
if [[ -n "$MAX_SESSIONS" ]]; then [[ "$MAX_SESSIONS" =~ ^[1-9][0-9]{0,5}$ ]] || die "Capacité invalide."; fi
if [[ -n "$EXTRA_EXCLUDE" ]]; then [[ "$EXTRA_EXCLUDE" =~ ^[0-9]{1,5}(,[0-9]{1,5})*$ ]] || die "Liste de ports invalide."; fi
if [[ -n "$EXTRA_EXCLUDE" ]]; then
 IFS=',' read -r -a exclusions <<< "$EXTRA_EXCLUDE"
 for e in "${exclusions[@]}"; do
    n=$((10#$e))
    (( n>=1 && n<=65535 && n!=PORT )) || die "Port exclu invalide ou identique au port interne."
 done
fi
# Stop before installing anything if this engine is already installed.
for f in /usr/local/lib/ssh-afrika-udp-native /etc/ssh-afrika-udp-native /etc/systemd/system/ssh-afrika-udp-native.service /etc/systemd/system/ssh-afrika-udp-native-gateway.service /etc/systemd/system/ssh-afrika-udp-native-firewall.service; do
 [[ ! -e "$f" && ! -L "$f" ]] || die "$f existe déjà. Aucun écrasement."
done
# Install missing dependencies from the distribution repositories only.
missing=()
for spec in python3:python3 openssl:openssl ip:iproute2 ss:iproute2 iptables:iptables curl:curl tar:tar useradd:passwd; do
 c=${spec%%:*}; pkg=${spec#*:}; command -v "$c" >/dev/null || missing+=("$pkg")
done
[[ -s /etc/ssl/certs/ca-certificates.crt ]] || missing+=(ca-certificates)
if ((${#missing[@]})); then
 apt-get update
 DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}"
fi
for c in python3 openssl ss ip iptables curl tar systemctl useradd install getent sha256sum; do
 command -v "$c" >/dev/null || die "Dépendance manquante: $c."
done
python3 - "$SSH_PORT" <<'PY' || die "SSH local TCP inaccessible. Vérifiez le service SSH et son port."
import socket,sys
with socket.create_connection(('127.0.0.1',int(sys.argv[1])),3): pass
PY
[[ -z "$(ss -H -lun "sport = :$PORT")" ]] || die "Le port UDP $PORT est occupé: choisissez --port."
[[ -z "$(iptables -w 10 -t nat -S SAFRIKA_UDP_NATIVE 2>/dev/null || true)" ]] || die "Une chaîne de redirection SSH Afrika existe déjà."
# Preserve every explicitly targeted UDP NAT rule, including DNS.
# Broad, negated or ambiguous NAT still blocks a full-range installation.
if ((ALL_PORTS)); then
 NAT_EXCLUDES=$(python3 - <<'AFRIKA_NAT_CHECK'
"""Preserve bounded UDP NAT rules. Decline broad/ambiguous NAT."""
import json,re,shlex,subprocess,sys,shutil

def port(value):
    if isinstance(value,bool) or not re.fullmatch(r"[0-9]{1,5}",str(value)):
        raise ValueError("port NAT non numérique")
    n=int(value)
    if not 1<=n<=65535: raise ValueError("port NAT hors intervalle")
    return n

def collect_iptables(text):
    protected=set()
    for line in text.splitlines():
        a=shlex.split(line)
        if not a or a[0]!='-A' or '-j' not in a:continue
        jump=a[a.index('-j')+1]
        if jump not in ('REDIRECT','DNAT'):continue
        proto=a[a.index('-p')+1] if '-p' in a else None
        if proto=='tcp' and '!' not in a:continue
        if proto!='udp' or '!' in a or '--dport' not in a:
            raise ValueError("redirection NAT large/ambiguë : "+line)
        # A clearly targeted source port is safe to preserve.
        protected.add(port(a[a.index('--dport')+1]))
        if '--to-ports' in a:
            protected.add(port(a[a.index('--to-ports')+1]))
        if '--to-destination' in a:
            target=a[a.index('--to-destination')+1]
            if ':' in target:protected.add(port(target.rsplit(':',1)[1]))
    return protected

def collect_nft(raw):
    protected=set()
    for node in raw.get('nftables',[]):
        rule=node.get('rule')
        if not rule:continue
        expr=rule.get('expr',[])
        actions=[v[k] for v in expr for k in ('dnat','redirect') if k in v]
        if not actions:continue
        protocols=set();udp_ports=set();ambiguous=False
        for v in expr:
            m=v.get('match')
            if not m:continue
            left=m.get('left',{});right=m.get('right');op=m.get('op')
            if not isinstance(left,dict):continue
            payload=left.get('payload',{})
            if payload.get('protocol') in ('udp','tcp'):
                protocols.add(payload['protocol'])
                if payload['protocol']=='udp' and payload.get('field')=='dport':
                    if op!='==':ambiguous=True
                    else:udp_ports.add(port(right))
            meta=left.get('meta',{})
            if meta.get('key')=='l4proto' and right in ('tcp','udp',6,17):
                if op!='==':ambiguous=True
                else:protocols.add('tcp' if right in ('tcp',6) else 'udp')
        if protocols=={'tcp'} and not ambiguous:continue
        if protocols!={'udp'} or ambiguous or len(udp_ports)!=1:
            raise ValueError("redirection nftables large/ambiguë dans "+str(rule.get('chain','?')))
        protected.update(udp_ports)
        for act in actions:
            if isinstance(act,dict) and 'port' in act:protected.add(port(act['port']))
    return protected

def main():
    try:
        protected=collect_iptables(subprocess.check_output(['iptables','-w','10','-t','nat','-S'],text=True))
        if shutil.which('nft'):
            protected.update(collect_nft(json.loads(subprocess.check_output(['nft','-j','list','ruleset'],text=True))))
        print(','.join(str(p) for p in sorted(protected)))
    except (ValueError,TypeError,IndexError,subprocess.CalledProcessError) as e:
        print("Protection NAT: "+str(e),file=sys.stderr)
        sys.exit(1)
if __name__=='__main__':main()
AFRIKA_NAT_CHECK
 ) || die "Redirection UDP ambiguë : installation tous ports annulée sans toucher au pare-feu."
 if [[ -n "$NAT_EXCLUDES" ]]; then
    echo "Ports de redirection existants préservés : $NAT_EXCLUDES"
    EXTRA_EXCLUDE="${EXTRA_EXCLUDE:+$EXTRA_EXCLUDE,}$NAT_EXCLUDES"
 fi
 # Persist the current UDP listener snapshot as well as excluding live listeners
 # every time the dedicated firewall is started.
 LISTENER_EXCLUDES=$(ss -H -lun | python3 -c 'import sys; p=set(); [p.add(int(a[3].rsplit(":",1)[-1])) for line in sys.stdin for a in [line.split()] if len(a)>3 and a[3].rsplit(":",1)[-1].isdigit()]; print(",".join(str(n) for n in sorted(p)))')
 if [[ -n "$LISTENER_EXCLUDES" ]]; then EXTRA_EXCLUDE="${EXTRA_EXCLUDE:+$EXTRA_EXCLUDE,}$LISTENER_EXCLUDES"; fi
 if [[ -n "$EXTRA_EXCLUDE" ]]; then
    EXTRA_EXCLUDE=$(python3 - "$PORT" "$EXTRA_EXCLUDE" <<'AFRIKA_EXCLUDE_CHECK'
import sys
p=sorted(set(int(x) for x in sys.argv[2].split(',') if x))
if int(sys.argv[1]) in p: sys.exit("Le port interne est réservé par un service : choisir --port.")
if any(not 1<=x<=65535 for x in p):sys.exit("Port réservé invalide")
print(','.join(str(x) for x in p))
AFRIKA_EXCLUDE_CHECK
    ) || die "Le port moteur est réservé par une règle existante."
    echo "Ports protégés (NAT et sockets existants) : $EXTRA_EXCLUDE"
 fi
fi
read -r IFACE LOCAL_IP < <(ip -j -4 route get 1.1.1.1 | python3 -c 'import json,sys;r=json.load(sys.stdin)[0];print(r["dev"],r.get("prefsrc") or r["src"])')
[[ "$IFACE" =~ ^[a-zA-Z0-9_.:-]+$ ]] || die "Interface réseau invalide."
python3 - "$LOCAL_IP" "$EXTRA_EXCLUDE" <<'PY'
import ipaddress,sys
ipaddress.IPv4Address(sys.argv[1])
for s in sys.argv[2].split(','):
 if s and not 1<=int(s)<=65535:sys.exit("Port exclu invalide")
PY
if [[ -z "$HOST" ]]; then
 if python3 - "$LOCAL_IP" <<'PY'
import ipaddress,sys
sys.exit(not ipaddress.ip_address(sys.argv[1]).is_global)
PY
 then HOST="$LOCAL_IP"
 else
    HOST=$(curl -4fsS --connect-timeout 5 --max-time 10 https://api.ipify.org) || die "IP publique introuvable. Précisez --host."
    python3 - "$HOST" <<'PY' || die "IP publique invalide."
import ipaddress,sys
ipaddress.IPv4Address(sys.argv[1])
PY
 fi
fi
if [[ -z "$MAX_SESSIONS" ]]; then
 # A planning default, not benchmarked capacity: approximately 8 MiB per
 # session out of 50% of RAM, with a lower bound for small test servers.
 ram=$(awk '/^MemTotal:/ {print int($2/1024);exit}' /proc/meminfo)
 MAX_SESSIONS=$((ram/16)); ((MAX_SESSIONS>=16)) || MAX_SESSIONS=16
fi
GATE_GLOBAL=$((MAX_SESSIONS*16)); ((GATE_GLOBAL>=512)) || GATE_GLOBAL=512
FD_LIMIT=$((GATE_GLOBAL+MAX_SESSIONS*4+1024))
((FD_LIMIT<=1048576)) || FD_LIMIT=1048576
# Cap rather than exceeding the process file descriptor budget.
((GATE_GLOBAL<=FD_LIMIT-1024)) || GATE_GLOBAL=$((FD_LIMIT-1024))
echo "Hôte $HOST, interface $IFACE, IPv4 locale $LOCAL_IP, UDP $PORT, capacité configurée $MAX_SESSIONS."
# Temporary private build directory; official Go release + checksum.
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
cd "$build"
cat > "$build/main.go" <<'AFRIKA_GO_SOURCE'
// SSH Afrika - experimental authenticated QUIC transport.
// This prototype is not a VPN or an ePro/Hysteria2 compatible implementation.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
    "strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	alpn = "ssh-afrika-quic-test/1"
	maxSessions = 16
	streamMarker = byte(1)
)

var sshTarget = "127.0.0.1:22"
var serverMaxSessions = 128
var serverIPRate = 240
var serverIPMax = 0

func tlsConfig(dir, serverName string, server bool) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("CA invalide")
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos: []string{alpn},
		SessionTicketsDisabled: true,
	}
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = roots
	} else {
		cfg.RootCAs = roots
		cfg.ServerName = serverName
	}
	return cfg, nil
}

// SSH-only mode uses a server certificate and the existing OpenSSH
// authentication. It is deliberately opt-in on the server.
func sshOnlyServerTLS(dir string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil { return nil, err }
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos: []string{alpn},
		ClientAuth: tls.NoClientCert,
		SessionTicketsDisabled: true,
	}, nil
}

type dialFunc func(*tls.Config) (*quic.Conn, error)

// This callback always enforces the DNS/IP name, validity, server usage,
// and either the standard public CA chain or an explicit SHA-256 pin.
// In discovery mode a non-public cert is reported but NOT accepted.
func serverOnlyClientTLS(name, pin string, discovery *string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: name,
		NextProtos: []string{alpn},
		SessionTicketsDisabled: true,
		InsecureSkipVerify: true, // replaced by the mandatory checks below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 { return errors.New("certificat TLS absent") }
			leaf := cs.PeerCertificates[0]
			now := time.Now()
			if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				return errors.New("certificat TLS hors validité")
			}
			if err := leaf.VerifyHostname(name); err != nil { return err }
			serverUsage := len(leaf.ExtKeyUsage) == 0
			for _, usage := range leaf.ExtKeyUsage {
				if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny { serverUsage = true }
			}
			if !serverUsage || leaf.IsCA { return errors.New("certificat TLS usage serveur invalide") }
			fingerprint := fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))
			if pin != "" {
				if fingerprint != pin { return errors.New("certificat TLS modifié") }
				return nil
			}
			intermediates := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] { intermediates.AddCert(c) }
			if _, err := leaf.Verify(x509.VerifyOptions{
				DNSName: name, Intermediates: intermediates,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}); err == nil { return nil }
			if discovery != nil { *discovery = fingerprint }
			return errors.New("certificat TLS non reconnu")
		},
	}
}

func prepareServerOnly(name, pin string, connect dialFunc) (*tls.Config, error) {
	if pin != "" {
		pin = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(pin), ":", ""))
		decoded, err := hex.DecodeString(pin)
		if err != nil || len(decoded) != 32 { return nil, errors.New("empreinte TLS invalide") }
		cfg := serverOnlyClientTLS(name, pin, nil)
        conn, err := connect(cfg)
        if err != nil { return nil, err }
        _ = conn.CloseWithError(0, "certificate verified")
        return cfg, nil
	}
	// Try public CA validation first. A private certificate fails the
	// handshake before any SSH stream or credential is sent.
	var found string
	conn, err := connect(serverOnlyClientTLS(name, "", &found))
	if err == nil {
		_ = conn.CloseWithError(0, "certificate verified")
		return serverOnlyClientTLS(name, "", nil), nil
	}
	if found == "" { return nil, err }
	fmt.Printf("QUIC_TRUST %s\n", found)
	// The Android parent displays the fingerprint and writes the approved
	// value to stdin. No yes-only or automatic first-use acceptance.
	answer, err := bufio.NewReader(io.LimitReader(os.Stdin, 256)).ReadString('\n')
	if err != nil || strings.TrimSpace(answer) != found {
		return nil, errors.New("certificat TLS refusé")
	}
	return serverOnlyClientTLS(name, found, nil), nil
}

// One local UDP socket across discovery and the final SSH connection.
// The protected Android UDP adapter can thus pin a single local peer.
func sharedDialer(remote string) (dialFunc, func(), error) {
	addr, err := net.ResolveUDPAddr("udp", remote)
	if err != nil { return nil, nil, err }
	network := "udp4"
	if addr.IP.To4() == nil { network = "udp6" }
	sock, err := net.ListenUDP(network, nil)
	if err != nil { return nil, nil, err }
	tr := &quic.Transport{Conn:sock}
	connect := func(cfg *tls.Config) (*quic.Conn,error) {
		ctx,cancel := context.WithTimeout(context.Background(),15*time.Second)
		defer cancel()
		qc:=quicConfig()
		qc.DisablePathMTUDiscovery=true
		return tr.Dial(ctx,addr,cfg,qc)
	}
	return connect,func(){ _=tr.Close(); _=sock.Close() },nil
}

// Bound password attempts exposed through the QUIC front door. OpenSSH
// still performs all actual login and forwarding authorization.
type admissionEntry struct {
	start time.Time
	count, active int
}
type admission struct {
	mu sync.Mutex
	entries map[string]*admissionEntry
    lastSweep time.Time
    maxEntries int
}
func (a *admission) acquire(addr net.Addr) (func(), bool) {
	ip, _, err := net.SplitHostPort(addr.String())
	if err != nil { return nil,false }
	a.mu.Lock()
	defer a.mu.Unlock()
	now:=time.Now()
	if now.Sub(a.lastSweep) >= time.Minute {
        for key,e:=range a.entries {
            if e.active==0&&now.Sub(e.start)>=time.Minute {delete(a.entries,key)}
        }
        a.lastSweep=now
    }
	e:=a.entries[ip]
	if e==nil {
		if len(a.entries)>=a.maxEntries {return nil,false}
		e=&admissionEntry{start:now}
		a.entries[ip]=e
	}
	if now.Sub(e.start)>=time.Minute {e.start=now;e.count=0}
	if (serverIPMax>0&&e.active>=serverIPMax)||e.count>=serverIPRate {return nil,false}
	e.active++;e.count++
	return func(){a.mu.Lock();e.active--;a.mu.Unlock()},true
}

func quicConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout: 8 * time.Second,
		MaxIdleTimeout: 45 * time.Second,
		KeepAlivePeriod: 15 * time.Second,
		MaxIncomingStreams: 1,
		MaxIncomingUniStreams: -1,
		EnableDatagrams: true,
	}
}

// Every authenticated connection can carry a single SSH stream and a
// bounded echo probe. No unauthenticated relay or arbitrary target is exposed.
func echoProbe(conn *quic.Conn) {
	for i := 0; i < 4; i++ {
		b, err := conn.ReceiveDatagram(conn.Context())
		if err != nil {
			return
		}
		if len(b) == 32 {
			if err := conn.SendDatagram(b); err != nil {
				return
			}
		}
	}
}

// Preserve half closes; on error abort both copies so a dead peer cannot
// permanently occupy a worker. QUIC provides reliable stream delivery.
func bridge(s *quic.Stream, tcp *net.TCPConn) error {
	done := make(chan error, 2)
	go func() {
		_, err := io.Copy(s, tcp)
		if err == nil {
			err = s.Close()
		}
		done <- err
	}()
	go func() {
		_, err := io.Copy(tcp, s)
		if err == nil {
			err = tcp.CloseWrite()
		}
		done <- err
	}()
	var first error
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil && first == nil {
			first = err
			s.CancelRead(1)
			s.CancelWrite(1)
			_ = tcp.Close()
		}
	}
	return first
}

func handleServer(conn *quic.Conn) {
	defer conn.CloseWithError(0, "session finished")
	go echoProbe(conn)
	ctx, cancel := context.WithTimeout(conn.Context(), 20*time.Second)
	defer cancel()
	s, err := conn.AcceptStream(ctx)
	if err != nil {
		return // normal for a datagram-only probe
	}
	_ = s.SetReadDeadline(time.Now().Add(5*time.Second))
	var marker [1]byte
	if _, err := io.ReadFull(s, marker[:]); err != nil || marker[0] != streamMarker {
		_ = conn.CloseWithError(1, "invalid stream")
		return
	}
	_ = s.SetReadDeadline(time.Time{})
	c, err := net.DialTimeout("tcp4", sshTarget, 5*time.Second)
	if err != nil {
		log.Printf("SSH local indisponible: %v", err)
		_ = conn.CloseWithError(2, "local SSH unavailable")
		return
	}
	tcp := c.(*net.TCPConn)
	defer tcp.Close()
	log.Printf("Transport QUIC %s -> SSH local (authentification SSH requise)", conn.RemoteAddr())
	if err := bridge(s, tcp); err != nil {
		log.Printf("Fin du relais: %v", err)
	}
}

func serve(addr string, cfg *tls.Config, sshOnly bool) error {
	var listener *quic.Listener
	var err error
	if sshOnly {
		// Require QUIC Retry for this public test listener.
		udpAddr, e := net.ResolveUDPAddr("udp",addr)
		if e != nil { return e }
		socket,e := net.ListenUDP("udp",udpAddr)
		if e != nil { return e }
		defer socket.Close()
		tr:= &quic.Transport{Conn:socket,VerifySourceAddress:func(net.Addr)bool{return true}}
		defer tr.Close()
		listener,err=tr.Listen(cfg,quicConfig())
	} else {
		listener,err=quic.ListenAddr(addr,cfg,quicConfig())
	}
	if err != nil {return err}
	defer listener.Close()
	maxEntries:=serverMaxSessions*4
    if maxEntries<2048 {maxEntries=2048}
    gate:= &admission{entries:make(map[string]*admissionEntry),maxEntries:maxEntries}
	log.Printf("SSH Afrika expérimental : écoute QUIC/UDP sur %s; cible SSH %s; capacité %d", listener.Addr(), sshTarget, serverMaxSessions)
	slots := make(chan struct{}, serverMaxSessions)
	for {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return err
		}
		release:=func(){}
		if sshOnly {
			var ok bool
			release,ok=gate.acquire(conn.RemoteAddr())
			if !ok {_=conn.CloseWithError(3,"rate limited");continue}
		}
		select {
		case slots <- struct{}{}:
			go func(c *quic.Conn, done func()) {
				defer func() { <-slots;done() }()
				handleServer(c)
			}(conn,release)
		default:
			release()
			_ = conn.CloseWithError(3, "server busy")
		}
	}
}

func dial(remote string, cfg *tls.Config) (*quic.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Android forwards the QUIC UDP packets through a protected local
	// adapter. Loopback PMTU is larger than the actual network path.
	qc := quicConfig()
	qc.DisablePathMTUDiscovery = true
	return quic.DialAddr(ctx, remote, cfg, qc)
}

func probe(remote string, cfg *tls.Config, connect dialFunc) error {
	start := time.Now()
	conn, err := connect(cfg)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "probe finished")
	// Datagrams are not retransmitted by QUIC. Retry the echo with a
	// bounded per-attempt timeout, without falling back to TCP.
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	for i := 0; i < 3; i++ {
		if err := conn.SendDatagram(nonce); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(conn.Context(), 2*time.Second)
		b, err := conn.ReceiveDatagram(ctx)
		cancel()
		if err == nil && bytes.Equal(b, nonce) {
			fmt.Printf("UDP NATIF : OK (QUIC / TLS 1.3 / datagramme aller-retour)\n")
			fmt.Printf("Serveur : %s | Transport réseau : UDP | Temps total : %s\n", conn.RemoteAddr(), time.Since(start).Round(time.Millisecond))
			return nil
		}
	}
	return errors.New("QUIC établi, mais aucun écho de datagramme valide")
}

func handleClient(tcp *net.TCPConn, remote string, cfg *tls.Config, connect dialFunc) {
	defer tcp.Close()
	conn, err := connect(cfg)
	if err != nil {
		log.Printf("Échec QUIC: %v", err)
		return
	}
	defer conn.CloseWithError(0, "session finished")
	ctx, cancel := context.WithTimeout(conn.Context(), 8*time.Second)
	defer cancel()
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		log.Printf("Flux QUIC: %v", err)
		return
	}
	_ = s.SetWriteDeadline(time.Now().Add(5*time.Second))
	if _, err := s.Write([]byte{streamMarker}); err != nil {
		log.Printf("Initialisation QUIC: %v", err)
		return
	}
	_ = s.SetWriteDeadline(time.Time{})
	log.Printf("Transport QUIC/UDP ouvert vers %s", conn.RemoteAddr())
	if err := bridge(s, tcp); err != nil {
		log.Printf("Fin du relais: %v", err)
	}
}

func client(addr, remote string, cfg *tls.Config, connect dialFunc) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("le relais client doit écouter uniquement en loopback")
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer listener.Close()
	log.Printf("SSH local : %s -> QUIC/UDP %s", listener.Addr(), remote)
	slots := make(chan struct{}, maxSessions)
	for {
		c, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			go func(t *net.TCPConn) {
				defer func() { <-slots }()
				handleClient(t, remote, cfg, connect)
			}(c.(*net.TCPConn))
		default:
			_ = c.Close()
		}
	}
}

func main() {
	mode := flag.String("mode", "", "server, client ou probe")
	listen := flag.String("listen", "", "adresse d'écoute locale")
	remote := flag.String("remote", "", "serveur QUIC : IP:port")
	certDir := flag.String("cert-dir", "", "dossier de certificats")
	serverName := flag.String("server-name", "", "nom/IP certifié du serveur")
	sshOnly := flag.Bool("ssh-only",false,"certificat serveur + authentification SSH (sans certificat client)")
	serverPin := flag.String("server-pin","","empreinte SHA-256 du certificat serveur, facultative")
	sshPort:=flag.Int("ssh-port",22,"port SSH local TCP")
    limit:=flag.Int("max-sessions",128,"capacité simultanée QUIC configurable")
    ipRate:=flag.Int("ip-rate",240,"nouvelles sessions QUIC par minute et par IP")
    ipMax:=flag.Int("ip-max",0,"sessions simultanées par IP (0: limite globale uniquement)")
    flag.Parse()
    if *mode=="server" {
        if *sshPort<1||*sshPort>65535||*limit<1||*limit>1000000||*ipRate<1||*ipMax<0 {
            log.Fatal("paramètres serveur invalides")
        }
        sshTarget=net.JoinHostPort("127.0.0.1",strconv.Itoa(*sshPort))
        serverMaxSessions=*limit;serverIPRate=*ipRate;serverIPMax=*ipMax
    }
	if (!*sshOnly||*mode=="server")&&*certDir=="" {log.Fatal("-cert-dir requis")}
	switch *mode {
	case "server":
		if *listen == "" {
			*listen = "0.0.0.0:8443"
		}
		var cfg *tls.Config
		var err error
		if *sshOnly {cfg,err=sshOnlyServerTLS(*certDir)} else {cfg,err=tlsConfig(*certDir,"",true)}
		if err != nil {log.Fatal(err)}
		if err := serve(*listen, cfg,*sshOnly); err != nil {
			log.Fatal(err)
		}
	case "client", "probe":
		h, _, err := net.SplitHostPort(*remote)
		if err != nil || h == "" {
			log.Fatal("-remote IP:port requis")
		}
		if *serverName == "" {
			*serverName = h
		}
		var cfg *tls.Config
		connect:=dialFunc(func(c *tls.Config)(*quic.Conn,error){return dial(*remote,c)})
		if *sshOnly {
			var closeDial func()
			connect,closeDial,err=sharedDialer(*remote)
			if err != nil {log.Fatal(err)}
			defer closeDial()
			cfg,err=prepareServerOnly(*serverName,*serverPin,connect)
		} else {
			cfg,err=tlsConfig(*certDir,*serverName,false)
		}
		if err != nil {log.Fatal(err)}
		if *mode == "probe" {
			err = probe(*remote, cfg,connect)
		} else {
			if *listen == "" {
				*listen = "127.0.0.1:12722"
			}
			err = client(*listen, *remote, cfg,connect)
		}
		if err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatal("-mode server, client ou probe requis")
	}
}
AFRIKA_GO_SOURCE
cat > "$build/go.mod" <<'AFRIKA_GO_MOD'
module ssh-afrika/udp-native-test

go 1.24.0

require github.com/quic-go/quic-go v0.59.1
AFRIKA_GO_MOD
cat > "$build/install-inner.sh" <<'AFRIKA_INSTALL_INNER'
#!/usr/bin/env bash
# SSH Afrika UDP Custom - installation permanente, version 1.
set -Eeuo pipefail
umask 077
usage(){
  cat <<'EOF'
Usage (root, Ubuntu/Debian avec systemd):
  bash install-ssh-afrika-udp.sh --host IP_OU_DOMAINE [--port 8443] --engine /chemin/ssh-afrika-quic-sshonly-linux-amd64

Le moteur est celui compilé et testé avec SSH Afrika 1.0.2.63.
Le script ne modifie ni SSH, ni les comptes, ni iptables, ni un UDPGW existant.
Un compte SSH autorisé à ouvrir des canaux TCP est nécessaire.
Le port UDP demandé doit être disponible ET autorisé par le pare-feu du VPS.
EOF
}
HOST=""; PORT=8443; ENGINE=""
while (($#)); do
    case "$1" in
      --host) HOST="${2:?Hôte requis}"; shift 2 ;;
      --port) PORT="${2:?Port requis}"; shift 2 ;;
      --engine) ENGINE="${2:?Binaire requis}"; shift 2 ;;
      --help|-h) usage; exit 0 ;;
      *) usage >&2; exit 2 ;;
    esac
done
die(){ echo "ERREUR : $*" >&2; exit 1; }
[[ $EUID == 0 ]] || die "Exécutez en root."
[[ -n "$HOST" && -n "$ENGINE" ]] || { usage; exit 2; }
for c in python3 openssl ss systemctl useradd install getent; do
    command -v "$c" >/dev/null || die "Dépendance manquante : $c."
done
[[ -d /run/systemd/system ]] || die "systemd doit être démarré."
[[ "$PORT" =~ ^[0-9]{1,5}$ ]] || die "Port UDP invalide."
PORT=$((10#$PORT)); (( PORT>=1 && PORT<=65535 )) || die "Port UDP invalide."
ENGINE=$(realpath "$ENGINE")
[[ -s "$ENGINE" && -f "$ENGINE" ]] || die "Binaire introuvable."
HOST_SAN=$(python3 - "$HOST" <<'PY'
import ipaddress,re,sys
h=sys.argv[1]
try:
    ip=ipaddress.ip_address(h)
    if ip.version!=4: raise ValueError("IPv4 ou domaine requis")
    print("IP:"+str(ip))
except ValueError:
    if not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,62}",h):
        sys.exit("Adresse IPv4 ou nom DNS valide attendu.")
    print("DNS:"+h.lower())
PY
) || die "Hôte invalide."
APP=/usr/local/lib/ssh-afrika-udp-native
CONF=/etc/ssh-afrika-udp-native
QUIC=ssh-afrika-udp-native.service
GATE=ssh-afrika-udp-native-gateway.service
ACCOUNT=ssh-afrika-udp-native
FIRE=ssh-afrika-udp-native-firewall.service
# Never overwrite previous installations, binaries or units.
for f in "$APP" "$CONF" "/etc/systemd/system/$QUIC" "/etc/systemd/system/$GATE" "/etc/systemd/system/$FIRE"; do
    [[ ! -e "$f" && ! -L "$f" ]] || die "$f existe : installation déjà présente, aucun écrasement."
done
for unit in "$QUIC" "$GATE" "$FIRE"; do
    [[ "$(systemctl show "$unit" -p LoadState --value)" == "not-found" ]] || die "Unité $unit déjà présente."
done
[[ -z "$(ss -H -lun "sport = :$PORT")" ]] || die "Le port UDP $PORT est déjà utilisé. Ne stoppez que votre ancien test si nécessaire."
python3 - "$SSH_PORT" <<'PY' || die "OpenSSH local TCP doit être actif."
import socket,sys
with socket.create_connection(('127.0.0.1',int(sys.argv[1])),3): pass
PY
existing_gateway=0
if [[ -n "$(ss -H -ltn 'sport = :7300')" ]]; then
    existing_gateway=1
    echo "Passerelle TCP 7300 existante : elle sera vérifiée et réutilisée."
fi
# All files created by this invocation are tracked for targeted rollback.
work=$(mktemp -d)
own_account=0
app_created=0; conf_created=0; quic_created=0; gate_created=0; fire_created=0
committed=0
cleanup(){
    rc=$?
    trap - EXIT
    if (( ! committed )); then
        echo "Installation incomplète : retrait uniquement des composants créés par ce script." >&2
        if (( quic_created )); then systemctl disable --now "$QUIC" >/dev/null 2>&1 || true; rm -f "/etc/systemd/system/$QUIC"; fi
        if (( fire_created )); then systemctl disable --now "$FIRE" >/dev/null 2>&1 || true; rm -f "/etc/systemd/system/$FIRE"; fi
        if (( gate_created )); then systemctl disable --now "$GATE" >/dev/null 2>&1 || true; rm -f "/etc/systemd/system/$GATE"; fi
        systemctl daemon-reload >/dev/null 2>&1 || true
        if (( app_created )); then rm -rf -- "$APP"; fi
        if (( conf_created )); then rm -rf -- "$CONF"; fi
        if (( own_account )); then userdel "$ACCOUNT" >/dev/null 2>&1 || true; fi
    fi
    rm -rf -- "$work"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Validate any existing listener using an actual UDPGW DNS reply.
cat > "$work/udpgw.py" <<'AFRIKA_GATEWAY_PY'
#!/usr/bin/env python3
"""Small loopback-only PacketProto UDP gateway for the SSH Afrika relay."""
import asyncio
import collections
import ipaddress
import os
import socket
import struct
import time

KEEPALIVE, REBIND, IPV6 = 1, 2, 8
MAX_SESSIONS = int(os.environ.get("AFRIKA_GATEWAY_SESSIONS", "128"))
MAX_FLOWS = int(os.environ.get("AFRIKA_GATEWAY_FLOWS", "128"))
MAX_GLOBAL = int(os.environ.get("AFRIKA_GATEWAY_GLOBAL", "4096"))
MAX_BUFFER, IDLE = 262144, 90
sessions = set()
flows_total = 0

def allowed(address):
    ip = ipaddress.ip_address(address)
    return ip.is_global and not ip.is_multicast and not ip.is_reserved and not (
        ip.version == 6 and (ip.ipv4_mapped or ip.is_site_local or ip.sixtofour or ip.teredo)
    )

def frame(body):
    return struct.pack('<H', len(body)) + body

class Flow(asyncio.DatagramProtocol):
    def __init__(self, session, ident, raw, port):
        self.session, self.ident, self.raw, self.port = session, ident, raw, port
        self.last = time.monotonic()
        self.transport = None
        self.closed = False

    def connection_made(self, transport):
        self.transport = transport
        if self.closed:
            transport.close()

    def datagram_received(self, data, addr):
        if self.closed or self.session.closed or self.session.flows.get(self.ident) is not self:
            return
        self.last = time.monotonic()
        flags = IPV6 if len(self.raw) == 16 else 0
        body = bytes([flags]) + struct.pack('<H', self.ident) + self.raw + struct.pack('!H', self.port) + data
        if len(body) <= 65535:
            self.session.deliver(frame(body))

    def error_received(self, exc):
        # An unreachable individual destination must not kill the gateway.
        pass

    def close(self):
        global flows_total
        if not self.closed:
            self.closed = True
            flows_total -= 1
            if self.transport:
                self.transport.close()

class Session:
    def __init__(self, reader, writer, policy=allowed):
        self.reader, self.writer, self.policy = reader, writer, policy
        self.flows = collections.OrderedDict()
        self.closed = False

    def deliver(self, data):
        if not self.closed and not self.writer.is_closing():
            if self.writer.transport.get_write_buffer_size() + len(data) <= MAX_BUFFER:
                self.writer.write(data)  # bounded: drop UDP on backpressure

    def forget(self, ident):
        flow = self.flows.pop(ident, None)
        if flow:
            flow.close()

    async def run(self):
        global flows_total
        try:
            while not self.closed:
                head = await asyncio.wait_for(self.reader.readexactly(2), IDLE)
                n = struct.unpack('<H', head)[0]
                if n < 3:
                    break
                body = await asyncio.wait_for(self.reader.readexactly(n), 10)
                now = time.monotonic()
                for k, v in list(self.flows.items()):
                    if now - v.last > IDLE:
                        self.forget(k)
                flags, ident = body[0], struct.unpack_from('<H', body, 1)[0]
                if flags & KEEPALIVE:
                    continue
                if flags & ~(REBIND | IPV6):
                    continue
                length = 16 if flags & IPV6 else 4
                offset = 3 + length + 2
                if len(body) < offset:
                    break
                raw = body[3:3+length]
                port = struct.unpack_from('!H', body, 3+length)[0]
                address = str(ipaddress.ip_address(raw))
                if flags & REBIND:
                    self.forget(ident)
                if not port or not self.policy(address) or len(body) - offset > 65507:
                    continue
                flow = self.flows.get(ident)
                if flow and (flow.raw != raw or flow.port != port):
                    continue
                if flow is None:
                    if len(self.flows) >= MAX_FLOWS:
                        self.forget(next(iter(self.flows)))
                    if flows_total >= MAX_GLOBAL:
                        continue
                    flow = Flow(self, ident, raw, port)
                    flows_total += 1
                    self.flows[ident] = flow
                    try:
                        await asyncio.wait_for(asyncio.get_running_loop().create_datagram_endpoint(
                            lambda: flow, remote_addr=(address, port),
                            family=socket.AF_INET6 if length == 16 else socket.AF_INET), 3)
                    except (OSError, asyncio.TimeoutError):
                        self.forget(ident)
                        continue
                self.flows.move_to_end(ident)
                flow.last = now
                if flow.transport and not flow.transport.is_closing():
                    try:
                        flow.transport.sendto(body[offset:])
                    except OSError:
                        pass
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            pass
        finally:
            self.closed = True
            for ident in list(self.flows):
                self.forget(ident)
            self.writer.close()
            try:
                await asyncio.wait_for(self.writer.wait_closed(), 3)
            except (OSError, asyncio.TimeoutError):
                pass

async def accept(reader, writer):
    if len(sessions) >= MAX_SESSIONS:
        writer.close()
        return
    session = Session(reader, writer)
    sessions.add(session)
    try:
        await session.run()
    finally:
        sessions.discard(session)

async def main():
    server = await asyncio.start_server(accept, '127.0.0.1', 7300, limit=131072)
    async with server:
        await server.serve_forever()

if __name__ == '__main__':
    asyncio.run(main())
AFRIKA_GATEWAY_PY
cat > "$work/probe-gateway.py" <<'AFRIKA_PROBE_PY'
#!/usr/bin/env python3
import socket, struct, secrets, sys
def read(sock,n):
    result=b''
    while len(result)<n:
        part=sock.recv(n-len(result))
        if not part: raise EOFError()
        result+=part
    return result
for ip in ('1.1.1.1','8.8.8.8'):
    try:
        tx=secrets.token_bytes(2)
        dns=tx+b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
        req=b'\x02\x01\x00'+socket.inet_aton(ip)+struct.pack('!H',53)+dns
        with socket.create_connection(('127.0.0.1',7300),3) as s:
            s.settimeout(5)
            s.sendall(struct.pack('<H',len(req))+req)
            body=read(s,struct.unpack('<H',read(s,2))[0])
            if len(body)>=21 and body[1:3]==b'\x01\x00' and body[9:11]==tx and body[11]&128:
                print('UDPGW local : DNS UDP OK')
                sys.exit(0)
    except (OSError,EOFError,struct.error):
        pass
print('UDPGW local : aucune réponse DNS UDP',file=sys.stderr)
sys.exit(1)
AFRIKA_PROBE_PY
cat > "$work/firewall.sh" <<'AFRIKA_FW_SCRIPT'
#!/usr/bin/env bash
# Owns only the two narrow jumps and one private IPv4 NAT chain.
set -euo pipefail
source /etc/ssh-afrika-udp-native/network.env
chain=SAFRIKA_UDP_NATIVE
tag=ssh-afrika-udp-native
ipt=(iptables -w 10)
jump=(-i "$IFACE" -d "$LOCAL_IP/32" -p udp -m comment --comment "$tag" -j "$chain")
accept=(-i "$IFACE" -d "$LOCAL_IP/32" -p udp --dport "$PORT" -m comment --comment "$tag" -j ACCEPT)
stop_rules(){
    while "${ipt[@]}" -t nat -C PREROUTING "${jump[@]}" 2>/dev/null; do
        "${ipt[@]}" -t nat -D PREROUTING "${jump[@]}"
    done
    while "${ipt[@]}" -C INPUT "${accept[@]}" 2>/dev/null; do
        "${ipt[@]}" -D INPUT "${accept[@]}"
    done
    if "${ipt[@]}" -t nat -S "$chain" >/dev/null 2>&1; then
        "${ipt[@]}" -t nat -F "$chain"
        "${ipt[@]}" -t nat -X "$chain"
    fi
}
case "${1:-}" in
 stop) stop_rules; exit ;;
 start)
    # Do not silently overwrite an unrelated chain.
    if "${ipt[@]}" -t nat -S "$chain" >/dev/null 2>&1; then
        echo "Chaîne $chain déjà présente; arrêt sans écrasement." >&2; exit 1
    fi
    if "${ipt[@]}" -C INPUT "${accept[@]}" 2>/dev/null; then
        echo "Règle INPUT déjà présente; arrêt sans doublon." >&2; exit 1
    fi
    # Reserve infrastructure ports, every currently occupied UDP socket,
    # and additional ports supplied by the administrator. TCP is untouched.
    excluded=$(python3 - "$PORT" "$EXTRA_EXCLUDE" <<'PY'
import re,subprocess,sys
engine=int(sys.argv[1])
ports={53,67,68,123,546,547,5353,5355}
for line in subprocess.check_output(['ss','-H','-lun'],text=True).splitlines():
    cols=line.split()
    if len(cols)>=4:
        s=cols[3].rsplit(':',1)[-1]
        if s.isdigit() and int(s)!=engine: ports.add(int(s))
for item in sys.argv[2].split(','):
    if item: ports.add(int(item))
ports.discard(engine)
print(' '.join(str(v) for v in sorted(ports)))
PY
)
    # A failed start must undo only our own rules.
    created=0
    trap 'rc=$?; if (( rc && created )); then stop_rules || true; fi' EXIT
    "${ipt[@]}" -t nat -N "$chain"; created=1
    if [[ "$ALL_PORTS" == 1 ]]; then
        for p in $excluded; do "${ipt[@]}" -t nat -A "$chain" -p udp --dport "$p" -j RETURN; done
        "${ipt[@]}" -t nat -A "$chain" -p udp --dport 1:65535 -j DNAT --to-destination "$LOCAL_IP:$PORT"
        # Append, so existing NAT rules retain precedence.
        "${ipt[@]}" -t nat -A PREROUTING "${jump[@]}"
    fi
    "${ipt[@]}" -I INPUT 1 "${accept[@]}"
    echo "UDP SSH Afrika : $LOCAL_IP:$PORT; exclus : $excluded"
    trap - EXIT
    ;;
 *) echo "Usage: $0 start|stop" >&2; exit 2 ;;
esac
AFRIKA_FW_SCRIPT
if (( existing_gateway )); then
    python3 "$work/probe-gateway.py" || die "TCP 7300 occupé, mais la passerelle UDPGW n'a pas répondu. Aucun remplacement."
fi
if getent passwd "$ACCOUNT" >/dev/null || getent group "$ACCOUNT" >/dev/null; then
    die "Compte/groupe système $ACCOUNT déjà présent ; vérifiez l'installation précédente."
fi
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$ACCOUNT"
own_account=1
mkdir -m 755 "$APP"; app_created=1
mkdir -m 750 "$CONF"; conf_created=1
chown root:"$ACCOUNT" "$CONF"
mkdir -m 750 "$CONF/server"
chown root:"$ACCOUNT" "$CONF/server"
install -o root -g root -m 755 "$ENGINE" "$APP/engine"
# Private certificate with stable SHA-256 pin, valid 3650 days. No private key exported.
# Isolate certificate extensions from system openssl.cnf (OpenSSL 1.1.1).
cat > "$work/africa-tls.cnf" <<AFRIKA_CERT_CNF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = SSH Afrika UDP
[server_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = $HOST_SAN
AFRIKA_CERT_CNF
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
    -config "$work/africa-tls.cnf" -extensions server_ext \
    -keyout "$work/key.pem" -out "$work/cert.pem"
install -o root -g "$ACCOUNT" -m 640 "$work/key.pem" "$CONF/server/key.pem"
install -o root -g root -m 644 "$work/cert.pem" "$CONF/server/cert.pem"
PIN=$(openssl x509 -in "$CONF/server/cert.pem" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr '[:upper:]' '[:lower:]')
[[ "$PIN" =~ ^[0-9a-f]{64}$ ]] || die "Empreinte TLS invalide."
printf '%s\n' "$HOST" > "$CONF/host"
printf '%s\n' "$PORT" > "$CONF/port"
printf '%s\n' "$PIN" > "$CONF/fingerprint"
chmod 644 "$CONF"/{host,port,fingerprint}
if (( ! existing_gateway )); then
    install -o root -g root -m 644 "$work/udpgw.py" "$APP/udpgw.py"
    cat > "/etc/systemd/system/$GATE" <<EOF
[Unit]
Description=SSH Afrika UDP gateway (loopback)
After=network.target

[Service]
Type=simple
User=$ACCOUNT
Group=$ACCOUNT
ExecStart=/usr/bin/python3 $APP/udpgw.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
UMask=0077
LimitNOFILE=$FD_LIMIT
Environment=AFRIKA_GATEWAY_SESSIONS=$MAX_SESSIONS
Environment=AFRIKA_GATEWAY_GLOBAL=$GATE_GLOBAL
Environment=AFRIKA_GATEWAY_FLOWS=128

[Install]
WantedBy=multi-user.target
EOF
    gate_created=1
    chmod 644 "/etc/systemd/system/$GATE"
fi
install -o root -g root -m 755 "$work/firewall.sh" "$APP/firewall.sh"
{
    printf 'IFACE=%q\n' "$IFACE"
    printf 'LOCAL_IP=%q\n' "$LOCAL_IP"
    printf 'PORT=%q\n' "$PORT"
    printf 'ALL_PORTS=%q\n' "$ALL_PORTS"
    printf 'EXTRA_EXCLUDE=%q\n' "$EXTRA_EXCLUDE"
} > "$CONF/network.env"
chmod 600 "$CONF/network.env"
fire_created=1
cat > "/etc/systemd/system/$FIRE" <<EOF
[Unit]
Description=SSH Afrika UDP dedicated IPv4 port redirection
After=network-online.target netfilter-persistent.service ufw.service firewalld.service
Wants=network-online.target
Before=$QUIC

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$APP/firewall.sh start
ExecStop=$APP/firewall.sh stop

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "/etc/systemd/system/$FIRE"
dependency=""
if (( gate_created )); then dependency="After=$GATE"; fi
# Only low UDP ports require this specific capability; no root daemon.
capability=""
if (( PORT<1024 )); then
    capability=$'AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE'
fi
cat > "/etc/systemd/system/$QUIC" <<EOF
[Unit]
Description=SSH Afrika UDP Custom (QUIC)
After=network-online.target ssh.service $FIRE
Requires=$FIRE
Wants=network-online.target
$dependency

[Service]
Type=simple
User=$ACCOUNT
Group=$ACCOUNT
WorkingDirectory=$CONF
ExecStart=$APP/engine -mode server -ssh-only -listen $LOCAL_IP:$PORT -cert-dir $CONF/server -ssh-port $SSH_PORT -max-sessions $MAX_SESSIONS -ip-rate $IP_RATE -ip-max 0
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
UMask=0077
LimitNOFILE=$FD_LIMIT
$capability

[Install]
WantedBy=multi-user.target
EOF
quic_created=1
chmod 644 "/etc/systemd/system/$QUIC"
systemctl daemon-reload
if (( gate_created )); then
    systemctl start "$GATE"
    sleep 1
    systemctl is-active --quiet "$GATE" || die "Passerelle locale arrêtée."
    python3 "$work/probe-gateway.py" || die "La nouvelle passerelle UDPGW ne reçoit pas de réponse DNS."
fi
systemctl start "$FIRE"
systemctl start "$QUIC"
sleep 2
systemctl is-active --quiet "$QUIC" || die "Le moteur UDP ne démarre pas."
[[ -n "$(ss -H -lun "sport = :$PORT")" ]] || die "Le moteur n'écoute pas le port UDP."
if (( gate_created )); then systemctl enable "$GATE"; fi
systemctl enable "$FIRE" "$QUIC"
committed=1
echo "===== SSH AFRIKA UDP CUSTOM INSTALLE ====="
echo "Port UDP : $PORT"
echo "Empreinte TLS : $PIN"
echo "Adresse avec vérification automatique (client 1.0.2.64) :"
echo "$HOST:$PORT~$PIN"
echo "Format du compte :"
echo "$HOST:$PORT~$PIN@UTILISATEUR:MOT_DE_PASSE"
echo "Remplacez les deux derniers champs par votre compte SSH existant."
echo "Capacité configurée : $MAX_SESSIONS sessions QUIC (estimation, non benchmarkée)."
if (( ALL_PORTS )); then
    echo "Les ports UDP disponibles sont redirigés vers $PORT (IPv4, $IFACE)."
    echo "Compte avec plage (sélectionner un port non réservé) :"
    echo "$HOST:1-65535~$PIN@UTILISATEUR:MOT_DE_PASSE"
    echo "Ports exclus : voir iptables -t nat -S SAFRIKA_UDP_NATIVE."
else echo "Seul le port UDP $PORT est activé."; fi
echo "Vérification depuis Android nécessaire; règles du fournisseur/cloud inchangées."
echo "Certificat valable 3650 jours (environ 10 ans) : renouveler avant expiration et diffuser la nouvelle empreinte."
echo "Service : systemctl status $QUIC"
echo "Journal : journalctl -u $QUIC -n 30 --no-pager"
echo "La passerelle est locale. SSH conserve ses propres règles et authentification."
AFRIKA_INSTALL_INNER
# Prefer an adequate installed Go, otherwise bootstrap an official stable release.
GO=""
if command -v go >/dev/null && go version 2>/dev/null | grep -Eq 'go1\.(2[4-9]|[3-9][0-9])\.'; then
 GO=$(command -v go)
else
 echo "Téléchargement de Go (source officielle, vérification SHA-256)."
 curl --proto '=https' --tlsv1.2 -fsSL --retry 2 --max-time 60 'https://go.dev/dl/?mode=json' -o releases.json
 read -r archive sha < <(python3 - "$GOARCH" <<'PY'
import json,re,sys
for rel in json.load(open('releases.json')):
 if not rel.get('stable'):continue
 for f in rel['files']:
  if f['kind']=='archive' and f['os']=='linux' and f['arch']==sys.argv[1] and re.fullmatch(r'go1\.\d+\.\d+\.linux-(amd64|arm64)\.tar\.gz', f['filename']) and re.fullmatch(r'[0-9a-f]{64}', f['sha256']):
   print(f['filename'],f['sha256']);sys.exit(0)
sys.exit('Distribution officielle Go introuvable')
PY
)
 [[ -n "$archive" && -n "$sha" ]] || die "Métadonnées Go invalides."
 curl --proto '=https' --tlsv1.2 -fsSL --retry 2 --max-time 600 "https://go.dev/dl/$archive" -o "$archive"
 printf '%s  %s\n' "$sha" "$archive" | sha256sum -c -
 tar -xzf "$archive"
 GO="$build/go/bin/go"
fi
mkdir "$build/src"; mv "$build/main.go" "$build/go.mod" "$build/src/"
cd "$build/src"
export GOMAXPROCS=1 GOFLAGS=-p=1 GOGC=30 GOMEMLIMIT=400MiB
export GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
"$GO" version
"$GO" mod tidy
"$GO" mod verify
CGO_ENABLED=0 "$GO" build -p=1 -trimpath -ldflags="-s -w" -o "$build/engine" .
# Server-native local probe, with a disposable certificate and random UDP port.
mkdir -m 700 "$build/pki"
# Explicit configuration prevents duplicate basicConstraints on OpenSSL 1.1.1.
cat > "$build/pki/africa-test.cnf" <<'AFRIKA_TEST_CERT_CNF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = localhost
[server_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1
AFRIKA_TEST_CERT_CNF
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 \
 -config "$build/pki/africa-test.cnf" -extensions server_ext \
 -keyout "$build/pki/key.pem" -out "$build/pki/cert.pem" >"$build/cert-test.log" 2>&1
TP=$(python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 s.bind(('127.0.0.1',0));print(s.getsockname()[1])
PY
)
PIN_TEST=$(openssl x509 -in "$build/pki/cert.pem" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr '[:upper:]' '[:lower:]')
TEST_PID=""
trap 'if [[ -n "$TEST_PID" ]]; then kill "$TEST_PID" 2>/dev/null || true; wait "$TEST_PID" 2>/dev/null || true; fi; rm -rf -- "$build"' EXIT
"$build/engine" -mode server -ssh-only -listen "127.0.0.1:$TP" -cert-dir "$build/pki" -max-sessions "$MAX_SESSIONS" -ssh-port "$SSH_PORT" >"$build/test.log" 2>&1 &
TEST_PID=$!
sleep 1
if ! kill -0 "$TEST_PID" 2>/dev/null || ! "$build/engine" -mode probe -ssh-only -remote "127.0.0.1:$TP" -server-pin "$PIN_TEST"; then
 cat "$build/test.log" >&2; die "Échec du test QUIC local. Aucun service permanent installé."
fi
kill "$TEST_PID" 2>/dev/null || true;wait "$TEST_PID" 2>/dev/null || true;TEST_PID=""
echo "===== TEST LOCAL UDP NATIF OK ====="
export IFACE LOCAL_IP ALL_PORTS EXTRA_EXCLUDE MAX_SESSIONS SSH_PORT IP_RATE GATE_GLOBAL FD_LIMIT
bash "$build/install-inner.sh" --host "$HOST" --port "$PORT" --engine "$build/engine"
SSH_AFRIKA_SERVER_V2_PAYLOAD
cat > "$work/menu.sh" <<'SSH_AFRIKA_MENU_PAYLOAD'
#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID -eq 0 ]] || { echo "Exécutez en root."; exit 1; }
CONF=/etc/ssh-afrika-udp-native
for f in host port fingerprint network.env server/cert.pem; do
    [[ -r "$CONF/$f" ]] || { echo "Installation UDP native non détectée : $f"; exit 1; }
done
command -v python3 >/dev/null || { echo "Python3 requis."; exit 1; }
dest=/usr/local/bin/udp-afrika
tmp=$(mktemp /tmp/udp-afrika-menu.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" <<'AFRIKA_MENU_PY'
#!/usr/bin/python3
"""SSH Afrika UDP menu for the native server. Never modifies SSH accounts."""
import getpass
import os
import pwd
import re
import shlex
import subprocess
import sys
from pathlib import Path

CONF = Path("/etc/ssh-afrika-udp-native")
SERVICE = "ssh-afrika-udp-native.service"
CHAIN = "SAFRIKA_UDP_NATIVE"

def cmd(*args):
    return subprocess.run(args, text=True, capture_output=True, timeout=20)

def config():
    host = (CONF / "host").read_text().strip()
    raw_port = (CONF / "port").read_text().strip()
    # Server installer uses IPv4 or a DNS hostname.
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", host):
        raise ValueError("Hôte serveur invalide.")
    if not raw_port.isdecimal() or not 1 <= int(raw_port) <= 65535:
        raise ValueError("Port serveur invalide.")
    all_ports = re.search(r"(?m)^ALL_PORTS=1\s*$", (CONF / "network.env").read_text()) is not None
    return host, int(raw_port), all_ports

def pin():
    result = cmd("openssl", "x509", "-in", str(CONF / "server/cert.pem"),
                 "-noout", "-fingerprint", "-sha256", "-checkend", "0")
    if result.returncode:
        raise ValueError("Certificat absent, invalide ou expiré.")
    match = re.search(r"(?im)^sha256 fingerprint=([0-9a-f:]+)$", result.stdout)
    if not match:
        raise ValueError("Empreinte TLS introuvable.")
    value = match.group(1).replace(":", "").lower()
    saved = (CONF / "fingerprint").read_text().strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", value) or value != saved:
        raise ValueError("Empreinte TLS différente de celle enregistrée sur le serveur.")
    return value

def ports():
    host, target, all_ports = config()
    if not all_ports:
        return host, target, False, set()
    result = cmd("iptables", "-w", "5", "-t", "nat", "-S", CHAIN)
    if result.returncode:
        raise ValueError("Redirection UDP absente : vérifiez le service.")
    excluded = set()
    found = False
    for line in result.stdout.splitlines():
        words = shlex.split(line)
        if "--dport" not in words or "-j" not in words:
            continue
        p = words[words.index("--dport") + 1]
        rule = words[words.index("-j") + 1]
        if rule == "RETURN":
            if not p.isdecimal() or not 1 <= int(p) <= 65535:
                raise ValueError("Règle d'exclusion non reconnue.")
            excluded.add(int(p))
        elif rule == "DNAT" and p == "1:65535" and "--to-destination" in words:
            dest = words[words.index("--to-destination") + 1]
            found = dest.rsplit(":", 1)[-1] == str(target)
    if not found:
        raise ValueError("Plage UDP non active : vérifiez le pare-feu.")
    return host, target, True, excluded

def candidates(account):
    # Ubuntu customer accounts normally have a non-system UID.
    return account.pw_uid >= 1000 and account.pw_uid != 65534 and re.fullmatch(r"[a-zA-Z0-9_.-]+", account.pw_name) is not None

def choose_spec(target, all_ports, excluded, entry):
    entry = entry.strip()
    if not entry or entry == "1-65535":
        if not entry and not all_ports:
            return str(target)
        if not all_ports:
            raise ValueError("Ce serveur est configuré pour un port unique.")
        return "1-65535"
    if not re.fullmatch(r"[0-9]{1,5}", entry) or not 1 <= int(entry) <= 65535:
        raise ValueError("Port invalide.")
    p = int(entry)
    if (not all_ports and p != target) or p in excluded:
        raise ValueError("Port réservé ou non pris en charge.")
    return str(p)

def make_account(host, spec, user, password, tls_pin=""):
    if not password or len(password) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in password):
        raise ValueError("Mot de passe vide ou contenant des caractères de contrôle.")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", user):
        raise ValueError("Identifiant invalide.")
    suffix = "~" + tls_pin if tls_pin else ""
    return f"{host}:{spec}{suffix}@{user}:{password}"

def generate(secure):
    host, target, all_ports, excluded = ports()
    # Check current certificate even for simple TOFU account format.
    fingerprint = pin()
    if cmd("systemctl", "is-active", "--quiet", SERVICE).returncode:
        raise ValueError("Le service UDP n’est pas actif.")
    user = input("Identifiant SSH existant : ").strip()
    try:
        account = pwd.getpwnam(user)
    except KeyError:
        raise ValueError("Ce compte SSH n'existe pas.")
    if not candidates(account):
        raise ValueError("Compte système/administrateur non pris en charge.")
    status = cmd("passwd", "-S", user)
    fields = status.stdout.split()
    if status.returncode or len(fields) < 2 or fields[1] != "P":
        raise ValueError("Compte sans mot de passe utilisable ou verrouillé.")
    if all_ports:
        print("Ports réservés : " + (", ".join(map(str, sorted(excluded))) or "aucun dans la chaîne"))
    default = "1-65535" if all_ports else str(target)
    spec = choose_spec(target, all_ports, excluded, input(f"Port UDP ou plage [{default}] : "))
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ValueError("Utilisez une session SSH interactive.")
    password = getpass.getpass("Mot de passe SSH actuel (masqué) : ")
    try:
        # No password is written to files, command arguments, shell history or logs.
        data = make_account(host, spec, user, password, fingerprint if secure else "")
        print("\nSSH UDP :")
        print(data)
        print("\nCopiez la ligne ci-dessus dans SSH Afrika.")
        if spec == "1-65535":
            print(f"Port conseillé : {target}. Les ports réservés restent exclus.")
        print("Le mot de passe saisi n'a pas été testé. Ne partagez ce compte qu'avec son titulaire.")
        input("Entrée pour revenir au menu...")
    finally:
        del password

def list_accounts():
    print("\nComptes locaux candidats (les droits SSH et l'expiration restent gérés par CGH) :")
    for a in sorted(pwd.getpwall(), key=lambda x: x.pw_name):
        if candidates(a):
            print(f"  {a.pw_name}")

def status():
    r = cmd("systemctl", "is-active", SERVICE)
    print("Service : " + (r.stdout.strip() or "état inconnu"))
    r = cmd("systemctl", "is-enabled", SERVICE)
    print("Démarrage : " + (r.stdout.strip() or "état inconnu"))
    h, p, enabled, excluded = ports()
    print(f"Serveur : {h}:{p}")
    print("Plage : " + ("1-65535, hors ports réservés" if enabled else str(p)))
    print("Ports réservés : " + (", ".join(map(str, sorted(excluded))) or "aucun dans la chaîne"))
    print("Empreinte TLS : " + pin())

def main():
    if os.geteuid() != 0:
        sys.exit("Exécutez en root.")
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        sys.exit("Ouvrez une session SSH interactive.")
    # Never intercept or replace the panel's create/delete/password commands.
    while True:
        print("\n========= SSH AFRIKA · UDP CUSTOM =========")
        print("1. Générer un compte SSH UDP (format simple)")
        print("2. Générer un compte avec certificat vérifié (recommandé)")
        print("3. Lister les comptes SSH locaux")
        print("4. Vérifier le service UDP")
        print("5. Redémarrer le service UDP")
        print("0. Retour / quitter")
        try:
            choice = input("Votre choix : ").strip()
            if choice == "0":
                return
            if choice in ("1", "2"):
                generate(choice == "2")
            elif choice == "3":
                list_accounts()
                print("Création, modification et suppression : utilisez les fonctions existantes de CGH.")
            elif choice == "4":
                status()
            elif choice == "5":
                print("Le redémarrage interrompt momentanément les sessions UDP actives.")
                if input("Confirmer (oui/non) : ").strip().lower() == "oui":
                    r = cmd("systemctl", "restart", SERVICE)
                    print("Redémarrage réussi." if r.returncode == 0 else "Échec du redémarrage : consultez systemctl status.")
            else:
                print("Choix invalide.")
        except (EOFError, KeyboardInterrupt):
            print("\nRetour au menu principal.")
            return
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            print("Erreur : " + str(e))

if __name__ == "__main__":
    main()
AFRIKA_MENU_PY
python3 - "$tmp" <<'PY_CHECK'
import pathlib, sys
p=pathlib.Path(sys.argv[1])
compile(p.read_text(), str(p), "exec")
PY_CHECK
if [[ -e "$dest" || -L "$dest" ]]; then
    if [[ -f "$dest" && ! -L "$dest" ]] && cmp -s "$dest" "$tmp"; then
        echo "Menu déjà installé."
        exit 0
    fi
    echo "Une commande udp-afrika existe déjà : aucun remplacement."
    exit 1
fi
install -o root -g root -m 755 "$tmp" "$dest"
echo "===== MENU UDP AFRIKA INSTALLÉ ====="
echo "Ouvrir avec : udp-afrika"
echo "Aucun compte, service, pare-feu ou menu CGH modifié."
SSH_AFRIKA_MENU_PAYLOAD
for arg in "$@"; do
    if [[ "$arg" == --help || "$arg" == -h ]]; then
        bash "$work/server.sh" --help
        echo "v5 : certificat privé de 3650 jours et menu udp-afrika inclus."
        exit 0
    fi
done
CONF=/etc/ssh-afrika-udp-native
APP=/usr/local/lib/ssh-afrika-udp-native
UNIT=/etc/systemd/system/ssh-afrika-udp-native.service
if [[ -e "$CONF" || -e "$APP" || -e "$UNIT" || -L "$CONF" || -L "$APP" || -L "$UNIT" ]]; then
    [[ $# -eq 0 ]] || die "Installation existante : aucun paramètre serveur ne sera modifié."
    [[ -x "$APP/engine" && -r "$CONF/host" && -r "$CONF/port" && -r "$CONF/fingerprint" && -r "$CONF/network.env" && -r "$CONF/server/cert.pem" && -f "$UNIT" ]] || die "Installation partielle ou inconnue. Aucun remplacement."
    systemctl is-active --quiet ssh-afrika-udp-native.service || die "Moteur déjà présent, mais inactif. Vérifiez son état avant de continuer."
    echo "Moteur UDP déjà installé et actif : conservé."
else
    bash "$work/server.sh" "$@"
fi
bash "$work/menu.sh"
echo "===== SSH AFRIKA UDP + MENU : OK ====="
echo "Gestion des configurations : udp-afrika"
echo "Les comptes SSH restent gérés par votre outil habituel."
