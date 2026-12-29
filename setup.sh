#!/usr/bin/env bash
# Bozkurt Güvenlik Duvarı kurulumu. Temiz bir Debian 13 (ya da 12) üzerinde root olarak çalıştırın.
#   sudo ./setup.sh                                   sorarak kurar
#   sudo ./setup.sh --wan eno1 --lan eno2 --mgmt eno3 --evet
set -Eeuo pipefail

# İlk giriş: kullanıcı "admin". Bu şifre herkese açık olduğundan ilk girişte değiştirilmesi ZORUNLUDUR.
ILK_KULLANICI="admin"
ILK_SIFRE='Bu+374584'

KOK="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WAN="" LAN="" MGMT="" WAN_ADRES="" WAN_GECIT="" AD="bozkurt" IPS="true" EVET=0 ZORLA=0
GUNLUK=/var/log/bozkurt-kurulum.log
TS=$(date +%Y%m%d%H%M%S)

bilgi() { printf '\033[1;36m[bozkurt]\033[0m %s\n' "$*"; }
uyar()  { printf '\033[1;33m[uyarı]\033[0m %s\n' "$*" >&2; }
dur()   { printf '\033[1;31m[hata]\033[0m %s\n' "$*" >&2; exit 1; }
trap 'dur "Satır $LINENO başarısız oldu. Ayrıntı: $GUNLUK"' ERR

kullanim() {
  cat <<Y
Kullanım: sudo ./setup.sh [seçenekler]
  --wan  <aygıt>        İnternet arayüzü
  --lan  <aygıt>        İç ağ arayüzü (VLAN trunk)
  --mgmt <aygıt>        Ayrı yönetim arayüzü (yoksa LAN'ın etiketsiz ağı yönetim olur)
  --wan-adres <ip/mm>   Sabit dış adres (yazılmazsa DHCP)
  --wan-gecit <ip>      Dış ağ geçidi
  --ad <isim>           Makine adı (varsayılan: bozkurt)
  --ips-kapali          Suricata'yı kurar ama açmaz
  --evet                Onay sormaz
  --zorla               Debian dışı ya da eski sürümde de dener (desteklenmez)
Y
}
while [ $# -gt 0 ]; do
  case "$1" in
    --wan|--lan|--mgmt|--wan-adres|--wan-gecit|--ad) [ $# -ge 2 ] || dur "$1 bir değer ister"
      case "$1" in --wan) WAN=$2;; --lan) LAN=$2;; --mgmt) MGMT=$2;; --wan-adres) WAN_ADRES=$2;; --wan-gecit) WAN_GECIT=$2;; --ad) AD=$2;; esac; shift 2;;
    --ips-kapali) IPS=false; shift;;
    --evet) EVET=1; shift;;
    --zorla) ZORLA=1; shift;;
    -h|--help|--yardim) kullanim; exit 0;;
    *) kullanim; dur "Bilinmeyen seçenek: $1";;
  esac
done

[ "$(id -u)" = 0 ] || dur "root olarak çalıştırın: sudo ./setup.sh"
[ -f "$KOK/src/bozkurt/cli.py" ] || dur "setup.sh tek başına çalışmaz; depoyu bütün olarak indirin (git clone)."
# shellcheck disable=SC1091
. /etc/os-release
if [ "${ID:-}" != debian ] || [ "${VERSION_ID:-0}" -lt 12 ] 2>/dev/null; then
  [ $ZORLA = 1 ] || dur "Debian 12 ya da 13 gerekli (bulunan: ${PRETTY_NAME:-bilinmiyor})."
  uyar "Desteklenmeyen sistem: ${PRETTY_NAME:-bilinmiyor}"
fi

# ---------- arayüz seçimi
mapfile -t AYGITLAR < <(for y in /sys/class/net/*; do a=${y##*/}; [ -e "$y/device" ] && echo "$a"; done)
sor() { # sor <değişken> <soru> <varsayılan>
  local c
  [ $EVET = 0 ] || dur "--evet ile birlikte $2 seçeneği de verilmeli"
  read -r -p "$2 [$3]: " c </dev/tty || dur "Girdi okunamadı"
  printf -v "$1" '%s' "${c:-$3}"
}
if [ -z "$WAN" ] || [ -z "$LAN" ]; then
  echo "Bulunan ağ kartları:"
  for a in "${AYGITLAR[@]}"; do
    echo "  $a  $(cat "/sys/class/net/$a/address")  $(cat "/sys/class/net/$a/operstate")  $(ip -4 -br addr show "$a" 2>/dev/null | awk '{print $3}')"
  done
  [ -n "$WAN" ] || sor WAN "İnternet arayüzü (--wan)" "${AYGITLAR[0]:-}"
  [ -n "$LAN" ] || sor LAN "İç ağ arayüzü (--lan)" "${AYGITLAR[1]:-}"
  [ -n "$MGMT" ] || [ $EVET = 1 ] || { read -r -p "Ayrı yönetim arayüzü (yoksa boş bırakın): " MGMT </dev/tty; }
fi
for a in "$WAN" "$LAN" ${MGMT:+"$MGMT"}; do
  [ -e "/sys/class/net/$a" ] || dur "Ağ kartı bulunamadı: '$a'"
done
if [ "$WAN" = "$LAN" ] || [ "$WAN" = "$MGMT" ] || [ "$LAN" = "$MGMT" ]; then dur "Her görev için ayrı ağ kartı gerekli"; fi
if [ -n "$WAN_ADRES" ] && [ -z "$WAN_GECIT" ]; then dur "--wan-adres ile --wan-gecit de verilmeli"; fi

cat <<Y

  İnternet : $WAN (${WAN_ADRES:-DHCP})
  İç ağ    : $LAN (VLAN 11-14 personel, 20 telefon, 30 misafir, 50 sunucu)
  Yönetim  : ${MGMT:-$LAN etiketsiz} -> 10.99.0.1/24
  IPS      : $IPS

  Kurulum, makinenin ağ ayarlarını değiştirir. Değişiklik YENİDEN BAŞLATINCA etkin olur.
  Sonrasında SSH ve web paneli yalnız yönetim ağından açılır, root ile SSH kapanır.

Y
if [ $EVET = 0 ]; then read -r -p "Devam edilsin mi? [evet/hayır] " c </dev/tty; [ "$c" = evet ] || dur "Vazgeçildi"; fi

exec > >(tee -a "$GUNLUK") 2>&1
umask 022

# ---------- paketler
bilgi "Paketler kuruluyor (birkaç dakika sürebilir)"
export DEBIAN_FRONTEND=noninteractive
# Servisler ayarlanmadan başlamasın
if [ ! -e /usr/sbin/policy-rc.d ]; then
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d
  trap 'rm -f /usr/sbin/policy-rc.d' EXIT
fi
apt-get update -q
PAKET=(nftables conntrack conntrackd ulogd2 frr frr-pythontools strongswan-swanctl charon-systemd ocserv
  suricata suricata-update unbound dns-root-data kea-dhcp4-server keepalived chrony snmpd softflowd rsyslog logrotate
  openssh-server sudo libpam-pwquality cracklib-runtime cockpit-ws cockpit-bridge cockpit-system plymouth plymouth-themes plymouth-label
  python3 python3-yaml python3-cryptography python3-ldap3 iproute2 iputils-ping tcpdump traceroute ethtool irqbalance curl ca-certificates openssl nano unattended-upgrades)
apt-get install -y -q --no-install-recommends "${PAKET[@]}"

# ---------- program
bilgi "Bozkurt kuruluyor"
install -d /usr/local/lib/bozkurt /etc/bozkurt/uretilen /var/lib/bozkurt/{gecmis,feeds} /var/log/bozkurt
chmod 0750 /etc/bozkurt; chmod 0700 /var/lib/bozkurt/gecmis; chmod 0755 /var/lib/bozkurt /var/lib/bozkurt/feeds
chown root:adm /var/log/bozkurt; chmod 0751 /var/log/bozkurt   # ulogd kendi dosyasına ulaşabilsin
[ -f /var/log/bozkurt/oturum.log ] || install -o ulog -g adm -m 0640 /dev/null /var/log/bozkurt/oturum.log
for f in duvar dhcp vpn dns yonetim; do
  [ -f "/var/log/bozkurt/$f.log" ] || install -o "$(id -un syslog 2>/dev/null || echo root)" -g adm -m 0640 /dev/null "/var/log/bozkurt/$f.log"
done
rm -rf /usr/local/lib/bozkurt/bozkurt
cp -r "$KOK/src/bozkurt" /usr/local/lib/bozkurt/
rm -rf /usr/local/lib/bozkurt/bozkurt/__pycache__
install -m 0755 "$KOK"/sistem/betik/*.sh /usr/local/lib/bozkurt/
install -m 0644 "$KOK/sistem/drop.conf" /etc/bozkurt/drop.conf
install -m 0644 "$KOK/config/ornek-kurallar.yaml" /usr/local/lib/bozkurt/ornek-kurallar.yaml
# Giriş ve uyarı sayfası yetkisiz bir hesapla çalışır
id bozkurt-portal >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin bozkurt-portal
[ -f /etc/bozkurt/portal.pem ] || install -m 0600 /dev/null /etc/bozkurt/portal.pem
cat > /usr/local/sbin/bozkurt <<'Y'
#!/bin/sh
exec /usr/bin/env PYTHONPATH=/usr/local/lib/bozkurt PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -m bozkurt "$@"
Y
chmod 0755 /usr/local/sbin/bozkurt
install -m 0644 "$KOK"/sistem/systemd/bozkurt-*.{service,timer} /etc/systemd/system/
install -D -m 0644 "$KOK/sistem/systemd/suricata.conf" /etc/systemd/system/suricata.service.d/bozkurt.conf
for s in kea-dhcp4-server unbound frr ocserv strongswan keepalived; do
  install -d "/etc/systemd/system/$s.service.d"
  printf '[Unit]\nStartLimitIntervalSec=0\n\n[Service]\nRestart=on-failure\nRestartSec=5\n' > "/etc/systemd/system/$s.service.d/bozkurt.conf"
done
install -d /etc/systemd/system/systemd-networkd-wait-online.service.d
printf '[Service]\nExecStart=\nExecStart=/lib/systemd/systemd-networkd-wait-online --any --timeout=30\n' > /etc/systemd/system/systemd-networkd-wait-online.service.d/bozkurt.conf

ULOG=$(dirname "$(find /usr/lib -name ulogd_inpflow_NFCT.so -print -quit)")
sed "s|@ULOG@|$ULOG|" "$KOK/sistem/ulogd.conf" > /etc/ulogd.conf

# ---------- ilk yapılandırma (varsa dokunulmaz)
if [ -f /etc/bozkurt/calisan.yaml ]; then
  bilgi "Var olan yapılandırma korunuyor"
else
  Q=$(( $(nproc) > 2 ? $(nproc) - 2 : 1 )); [ "$Q" -le 32 ] || Q=32
  if [ -n "$WAN_ADRES" ]; then W="{name: wan, device: $WAN, zone: dis, address: $WAN_ADRES, gateway: $WAN_GECIT}"; else W="{name: wan, device: $WAN, zone: dis, address: dhcp}"; fi
  Y="zone: yonetim, address: 10.99.0.1/24, dhcp: {range: 10.99.0.100-10.99.0.200}}"
  if [ -n "$MGMT" ]; then A="  - $W\n  - {name: lan, device: $LAN}\n  - {name: yonetim, device: $MGMT, $Y"; else A="  - $W\n  - {name: lan, device: $LAN, $Y"; fi
  A="$A" AD="$AD" IPS="$IPS" Q="$Q" python3 - "$KOK/config/varsayilan.yaml" > /etc/bozkurt/calisan.yaml.yeni <<'Y'
import os, sys
s = open(sys.argv[1], encoding="utf-8").read()
for a, b in (("@ARAYUZLER@", os.environ["A"].replace("\\n", "\n")), ("@HOSTNAME@", os.environ["AD"]), ("@IPS@", os.environ["IPS"]), ("@KUYRUK@", os.environ["Q"])):
    s = s.replace(a, b)
sys.stdout.reconfigure(encoding="utf-8")
print(s, end="")
Y
  chmod 0600 /etc/bozkurt/calisan.yaml.yeni; mv /etc/bozkurt/calisan.yaml.yeni /etc/bozkurt/calisan.yaml
fi

# ---------- çekirdek ayarları
bilgi "Çekirdek 4000 kullanıcı için ayarlanıyor"
MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
CT=$(( MB >= 15000 ? 2097152 : MB >= 7000 ? 1048576 : 262144 ))
cat > /etc/sysctl.d/90-bozkurt.conf <<Y
# ip_forward burada açılmaz; bozkurt-duvar.service kurallar yüklenince açar
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.neigh.default.gc_thresh1 = 8192
net.ipv4.neigh.default.gc_thresh2 = 16384
net.ipv4.neigh.default.gc_thresh3 = 32768
net.ipv4.ip_local_port_range = 10240 65535
net.core.netdev_max_backlog = 250000
net.core.netdev_budget = 600
net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.netfilter.nf_conntrack_max = $CT
net.netfilter.nf_conntrack_acct = 1
net.netfilter.nf_conntrack_events = 1
net.netfilter.nf_conntrack_tcp_timeout_established = 7200
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
net.netfilter.nf_conntrack_udp_timeout_stream = 120
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
fs.protected_fifos = 2
Y
printf 'nf_conntrack\nnft_queue\n8021q\nbonding\nxfrm_interface\nsch_cake\nifb\n' > /etc/modules-load.d/bozkurt.conf
printf 'options nf_conntrack hashsize=%s\noptions ifb numifbs=0\n' $((CT / 4)) > /etc/modprobe.d/bozkurt.conf

# ---------- yönetici hesabı
bilgi "'$ILK_KULLANICI' hesabı hazırlanıyor"
if [ ! -f /var/lib/bozkurt/.admin-hazir ]; then
  id "$ILK_KULLANICI" >/dev/null 2>&1 || useradd -m -s /bin/bash -c "Bozkurt yöneticisi" -U "$ILK_KULLANICI"
  usermod -s /bin/bash -aG sudo,adm "$ILK_KULLANICI"
  printf '%s:%s\n' "$ILK_KULLANICI" "$ILK_SIFRE" | chpasswd
  chage -d 0 "$ILK_KULLANICI"          # ilk girişte değiştirme zorunlu
  touch /var/lib/bozkurt/.admin-hazir  # setup.sh yeniden çalışırsa şifre sıfırlanmaz
fi
EV=$(getent passwd "$ILK_KULLANICI" | cut -d: -f6)
cat > "$EV/.bash_profile" <<'Y'
# Etkileşimli girişte Bozkurt komut satırı açılır; 'exit' ile kabuğa düşülür
[ -f ~/.bashrc ] && . ~/.bashrc
case $- in *i*) [ -t 0 ] && sudo /usr/local/sbin/bozkurt ;; esac
Y
chown "$ILK_KULLANICI:" "$EV/.bash_profile"
printf '%s ALL=(root) NOPASSWD: /usr/local/sbin/bozkurt\n' "$ILK_KULLANICI" > /etc/sudoers.d/bozkurt
chmod 0440 /etc/sudoers.d/bozkurt; visudo -cqf /etc/sudoers.d/bozkurt
install -d /etc/security/pwquality.conf.d
printf 'minlen = 12\nminclass = 3\nenforce_for_root\n' > /etc/security/pwquality.conf.d/bozkurt.conf

# ---------- SSH, panel, uyarı metni
install -d /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/10-bozkurt.conf <<'Y'
PermitRootLogin no
PermitEmptyPasswords no
MaxAuthTries 4
LoginGraceTime 30
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
Banner /etc/issue.net
Y
install -d /etc/cockpit
cat > /etc/cockpit/cockpit.conf <<Y
[WebService]
LoginTitle=Bozkurt Güvenlik Duvarı
AllowUnencrypted=false
[Session]
IdleTimeout=15
Banner=/etc/issue.cockpit
Y
UYARI="Bu sistem yalnız yetkili kişilerce kullanılabilir. Bütün işlemler kaydedilir."
printf '%s\n' "$UYARI" | tee /etc/issue.net > /etc/issue.cockpit
{ sed 's/\\/\\\\/g' "$KOK/sistem/kurt.txt"; printf '\n%s\n\\n  \\l\n\n' "$UYARI"; } > /etc/issue
: > /etc/motd
install -d /usr/share/cockpit/bozkurt
install -m 0644 "$KOK"/sistem/cockpit/bozkurt/* "$KOK/assets/logo.png" /usr/share/cockpit/bozkurt/
B=/usr/share/cockpit/branding/debian
if [ -d "$B" ]; then
  [ ! -f "$B/branding.css" ] || dpkg-divert --quiet --local --rename --divert "$B/branding.css.debian" --add "$B/branding.css"
  install -m 0644 "$KOK/sistem/cockpit/branding.css" "$B/branding.css"
  install -m 0644 "$KOK/assets/logo.png" "$B/bozkurt.png"
fi

# ---------- SNMP: v3 kullanıcısı tanımlanana dek yalnız yerel
printf 'agentaddress udp:161\nview sistem included .1.3.6.1.2.1\n# v3 kullanıcısı: systemctl stop snmpd; net-snmp-create-v3-user -ro -a SHA-256 -x AES <ad>\n' > /etc/snmp/snmpd.conf
# ---------- VPN sertifikası (geçici, kendinden imzalı) ve boş kullanıcı dosyaları
install -d -m 0755 /etc/ocserv
if [ ! -f /etc/ocserv/sunucu.key ]; then
  (umask 077; openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=$AD" -keyout /etc/ocserv/sunucu.key -out /etc/ocserv/sunucu.crt 2>/dev/null)
fi
for f in ocpasswd otp; do [ -f /etc/ocserv/$f ] || install -m 0600 /dev/null /etc/ocserv/$f; done
# Suricata kural dosyası yoksa başlamaz; imzalar ilk açılışta iner
install -d /var/lib/suricata/rules
[ -s /var/lib/suricata/rules/suricata.rules ] || echo '# imzalar ilk açılışta iner' > /var/lib/suricata/rules/suricata.rules

# ---------- açılış görselleri
bilgi "Bozkurt açılış ekranı kuruluyor"
P=/usr/share/plymouth/themes/bozkurt
install -d "$P"
install -m 0644 "$KOK"/sistem/plymouth/* "$KOK"/assets/{yazi,cubuk,cubuk-zemin}.png "$P/"
install -m 0644 "$KOK/assets/plymouth-logo.png" "$P/logo.png"
if command -v plymouth-set-default-theme >/dev/null; then plymouth-set-default-theme bozkurt
else install -d /etc/plymouth; printf '[Daemon]\nTheme=bozkurt\n' > /etc/plymouth/plymouthd.conf
  update-alternatives --quiet --install /usr/share/plymouth/themes/default.plymouth default.plymouth "$P/bozkurt.plymouth" 500 || true
fi
if [ -f /etc/default/grub ]; then
  install -D -m 0644 "$KOK/assets/grub.png" /boot/grub/bozkurt.png
  install -d /etc/default/grub.d
  cat > /etc/default/grub.d/bozkurt.cfg <<'Y'
GRUB_BACKGROUND=/boot/grub/bozkurt.png
GRUB_GFXMODE=1920x1080,1280x1024,1024x768,auto
GRUB_GFXPAYLOAD_LINUX=keep
GRUB_TIMEOUT=5
case " $GRUB_CMDLINE_LINUX_DEFAULT " in *" splash "*) ;; *) GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT splash plymouth.ignore-serial-consoles" ;; esac
Y
  if command -v update-grub >/dev/null; then update-grub; else uyar "update-grub bulunamadı; GRUB arka planı uygulanmadı"; fi
else
  uyar "GRUB bulunamadı; açılış menüsü görseli atlandı"
fi
if command -v update-initramfs >/dev/null; then update-initramfs -u; fi

# ---------- ağ: ifupdown yerine systemd-networkd (yeniden başlatınca)
bilgi "Yapılandırma denetleniyor ve yazılıyor"
/usr/local/sbin/bozkurt boot-render
if [ -f /etc/network/interfaces ] && ! grep -q "Bozkurt" /etc/network/interfaces; then
  cp -a /etc/network/interfaces "/etc/network/interfaces.bozkurt-yedek-$TS"
  if [ -d /etc/network/interfaces.d ]; then mv /etc/network/interfaces.d "/etc/network/interfaces.d.bozkurt-yedek-$TS"; fi
  printf '# Ağı Bozkurt yönetir (systemd-networkd)\nauto lo\niface lo inet loopback\n' > /etc/network/interfaces
fi
for s in NetworkManager nftables ufw firewalld softflowd cockpit-issue; do systemctl disable "$s" >/dev/null 2>&1 || true; done
systemctl mask cockpit-issue.service >/dev/null 2>&1 || true
if [ -L /etc/resolv.conf ]; then rm -f /etc/resolv.conf; fi
printf 'nameserver 127.0.0.1\nnameserver 9.9.9.9\noptions timeout:2\n' > /etc/resolv.conf
ln -sf /usr/share/zoneinfo/Europe/Istanbul /etc/localtime; echo Europe/Istanbul > /etc/timezone
echo "$AD" > /etc/hostname
grep -q "127.0.1.1.*\b$AD\b" /etc/hosts || echo "127.0.1.1 $AD.kurum.lan $AD" >> /etc/hosts
cat > /etc/apt/apt.conf.d/52bozkurt <<'Y'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "false";
Y

systemctl daemon-reload 2>/dev/null || true
systemctl enable systemd-networkd systemd-networkd-wait-online bozkurt-duvar bozkurt-acilis ulogd2 ssh cockpit.socket snmpd rsyslog irqbalance \
  bozkurt-akis.timer bozkurt-muhur.timer bozkurt-damga.timer bozkurt-imza.timer >/dev/null

rm -f /usr/sbin/policy-rc.d
cat <<Y

$(bilgi "Kurulum tamamlandı.")
  1. Yeniden başlatın:            reboot
  2. Bilgisayarınızı yönetim ağına bağlayın (${MGMT:-$LAN, etiketsiz}); 10.99.0.x adresi otomatik gelir.
  3. Web paneli:                  https://10.99.0.1:9090
     Komut satırı:                ssh $ILK_KULLANICI@10.99.0.1
  4. Kullanıcı: $ILK_KULLANICI   İlk şifre: $ILK_SIFRE   (ilk girişte en az 12 karakterlik yeni şifre istenir)
Y
