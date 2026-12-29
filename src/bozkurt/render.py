"""Doğrulanmış modelden servis yapılandırmalarını üretir. Dosya yazmaz, komut çalıştırmaz."""
import hashlib
import ipaddress as ip
import json
from .model import YEREL, liste, port_coz

URETILDI = "# Bozkurt tarafından üretildi. Elle değiştirmeyin; 'bozkurt' komutunu kullanın.\n"


def _kume(ar):
    p = []
    for a, b in ar:
        a, b = ip.IPv4Address(a), ip.IPv4Address(b)
        p.append(str(a) if a == b else f"{a}-{b}")
    return p[0] if len(p) == 1 else "{ " + ", ".join(p) + " }"


def _portlar(sv):
    """Servisleri proto başına tek nft eşleşmesinde toplar."""
    if sv is None:
        return [""]
    c = []
    for pr in ("tcp", "udp"):
        ar = []
        for a, b in sorted((a, b) for p, a, b in sv if p == pr):
            if ar and a <= ar[-1][1] + 1:
                ar[-1] = (ar[-1][0], max(b, ar[-1][1]))
            else:
                ar.append((a, b))
        if ar:
            m = [str(a) if a == b else f"{a}-{b}" for a, b in ar]
            c.append(f"{pr} dport " + (m[0] if len(m) == 1 else "{ " + ", ".join(m) + " }"))
    c += ["meta l4proto " + p for p, _, _ in sv if p in ("icmp", "esp", "gre")]
    return c


def kume_adi(tur, ad):
    """Kullanıcı (u) ya da grup (g) için nft küme adı"""
    return f"{tur}_{hashlib.sha256(ad.lower().encode()).hexdigest()[:14]}"


def nftables(m):
    c, v = m.c, m.c["vpn"]
    t = c["threat"]
    ra = v.get("remote_access") or {}
    ha = m.ha()

    def ifs(bolgeler):
        a = [x for z in bolgeler for x in m.bolge_aygitlari(z)]
        return "{ " + ", ".join(f'"{x}"' for x in a) + " }" if a else None

    disz = [z for z in m.bolgeler() if m.dis_mi(z)]
    icz = [z for z in m.bolgeler() if not m.dis_mi(z)]
    D = ifs(disz)
    I = ifs([z for z in icz if z != "vpn"])
    o = [URETILDI, "table inet bozkurt\ndelete table inet bozkurt\n", "table inet bozkurt {",
         "  set tehdit { type ipv4_addr; flags interval; auto-merge; }",
         "  set syn_sayac { type ipv4_addr; size 131072; flags dynamic,timeout; timeout 1m; }",
         "  set ssh_sayac { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 5m; }",
         "  set baglanti_sayac { type ipv4_addr; size 131072; flags dynamic; }",
         *(["  set oturumlu { type ipv4_addr; size 131072; flags timeout; }"] if m.portal() else []),
         *(f"  set {kume_adi(t, a)} {{ type ipv4_addr; size 65535; flags timeout; }}" for t, k in zip("ug", m.kimlikler()) for a in k),
         "  chain koruma {", "    type filter hook prerouting priority mangle; policy accept;",
         '    iifname "lo" accept',
         '    ct state invalid counter drop comment "gecersiz-paket"',
         '    tcp flags & (fin|syn) == (fin|syn) counter drop comment "bozuk-tcp"',
         '    tcp flags & (syn|rst) == (syn|rst) counter drop comment "bozuk-tcp"',
         '    tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 counter drop comment "bozuk-tcp"',
         f'    iifname {D} ip saddr @tehdit counter drop comment "tehdit-gelen"']
    if I:
        o.append(f'    iifname {I} ip daddr @tehdit limit rate 5/second log prefix "BZK-TEHDIT "')
        o.append(f'    iifname {I} ip daddr @tehdit counter drop comment "tehdit-giden"')
        o.append(f'    iifname {I} meta nfproto ipv4 ip saddr != 0.0.0.0 fib saddr . iif oif missing counter drop comment "sahte-kaynak"')
        o.append(f'    iifname {I} ct state new add @baglanti_sayac {{ ip saddr ct count over {t.get("max_connections_per_host", 3000)} }} counter drop comment "baglanti-siniri"')
    n = t.get("syn_per_second", 200)
    o.append(f'    iifname {D} tcp flags & (syn|ack) == syn update @syn_sayac {{ ip saddr limit rate over {n}/second burst {n*2} packets }} counter drop comment "syn-seli"')
    o += ["  }", "  chain giris {", "    type filter hook input priority filter; policy drop;",
          '    iifname "lo" accept', "    ct state established,related accept",
          "    meta l4proto ipv6-icmp icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept"]
    # yönlendirilmiş trafik değil, duvarın kendisi
    for i in m.arayuzler():
        d = m.aygit(i)
        if i.get("dhcp"):
            o.append(f'    iifname "{d}" udp dport 67 accept')
        if i["address"] == "dhcp":
            o.append(f'    iifname "{d}" udp sport 67 udp dport 68 accept')
        if ha and i["name"] in ha["vips"]:
            o.append(f'    iifname "{d}" ip protocol vrrp accept')
        if ha and i["name"] == ha["interface"]:
            o.append(f'    iifname "{d}" ip saddr {ha["peer"]} udp dport 3780 accept')
    ospf = c["routing"].get("ospf") or {}
    if ospf:
        for i in m.arayuzler():
            if i["name"] not in liste(ospf.get("passive")) and i["address"] != "dhcp" and \
               any(ip.IPv4Interface(i["address"]).network.overlaps(ip.IPv4Network(k)) for k in ospf["networks"]):
                o.append(f'    iifname "{m.aygit(i)}" ip protocol ospf accept')
    for k in liste((c["routing"].get("bgp") or {}).get("neighbors")):
        o.append(f'    ip saddr {k["ip"]} tcp dport 179 accept')
    if liste(v.get("sites")):
        o.append(f'    iifname {D} udp dport {{ 500, 4500 }} accept')
        o.append(f'    iifname {D} meta l4proto esp accept')
    if ra.get("enabled"):
        o.append(f'    iifname {D} meta l4proto {{ tcp, udp }} th dport {ra.get("port", 443)} accept')
    P = ifs(icz) if m.portal() else None
    if P:
        o.append(f'    iifname {P} tcp dport {{ 8080, 8443 }} ct status dnat accept')
    for z, a in c["zones"].items():
        f = ifs([z])
        if not f:
            continue
        for s in liste(a.get("services")):
            if s == "ping":
                o.append(f'    iifname {f} icmp type echo-request limit rate 50/second accept')
                continue
            if s == "ssh":
                o.append(f'    iifname {f} tcp dport 22 ct state new add @ssh_sayac {{ ip saddr limit rate over {t.get("ssh_per_minute", 10)}/minute }} counter drop comment "ssh-deneme"')
            for e in _portlar([port_coz(q, "") for q in liste(YEREL[s])]):
                o.append(f'    iifname {f} {e} accept')
    o += [f'    iifname {D} limit rate 5/second log prefix "BZK-RET-GIRIS "', '    counter comment "giris-ret"', "  }",
          "  chain iletim {", "    type filter hook forward priority filter; policy drop;",
          '    meta nfproto ipv6 counter drop comment "ipv6-kapali"',
          "    ct state established,related accept"]
    for p in liste(c["nat"].get("port_forwards")):
        sv = m.servisler(p["service"], "")
        if p.get("to_port"):
            sv = [(pr, p["to_port"], p["to_port"]) for pr, _, _ in sv]
        k = m.aglar(p.get("source", "any"), "")
        for e in _portlar(sorted(set(sv))):
            o.append(f'    ct status dnat {"ip saddr " + _kume(k) + " " if k else ""}ip daddr {p["to"]} {e} counter accept comment "pf:{p["name"]}"')
    u = c["users"]
    L = ifs(liste(u.get("login_zones"))) if u.get("enabled") else None
    muaf = f"ip saddr != {_kume(m.aglar(u['exempt'], ''))} " if L and liste(u.get("exempt")) else ""
    if L:
        o.append(f'    iifname {L} oifname {D} ip saddr != @oturumlu {muaf}counter reject with icmpx admin-prohibited comment "giris-yapilmamis"')
    for r in c["rules"]:
        if r.get("disabled"):
            continue
        b = []
        atla = False
        for yon, anah in (("iifname", "from"), ("oifname", "to")):
            z = liste(r.get(anah, "any"))
            if "any" not in z:
                f = ifs(z)
                atla |= f is None
                b.append(f"{yon} {f}")
        if atla:
            continue
        for yon, anah in (("saddr", "source"), ("daddr", "destination")):
            a = m.aglar(r.get(anah, "any"), "")
            if a:
                b.append(f"ip {yon} {_kume(a)}")
        z = r.get("schedule") or {}
        if z.get("days"):
            b.append("meta day { " + ", ".join(f'"{g}"' for g in liste(z["days"])) + " }")
        if "start" in z:
            b.append(f'meta hour "{z["start"]}"-"{z["end"]}"')
        karar = {"permit": "accept", "deny": "drop", "reject": "reject with icmpx admin-prohibited"}[r["action"]]
        kim = [f"ip saddr @{kume_adi(t, a)}" for t, k in (("u", "users"), ("g", "groups")) for a in liste(r.get(k))]
        for e, w in ((e, w) for e in _portlar(m.servisler(r.get("service", "any"), "")) for w in kim or [""]):
            es = " ".join(b + [x for x in (w, e) if x])
            if r.get("log") or r.get("alert"):
                o.append(f'    {es} limit rate 50/second log prefix "BZK-K{r["id"]}-{r["action"].upper()} "')
            o.append(f'    {es} counter {karar} comment "kural:{r["id"]}"')
    o += ['    limit rate 20/second log prefix "BZK-RET "', '    counter comment "ortuk-ret"', "  }"]
    i = c["ips"]
    if i.get("enabled"):
        q = i.get("queues", 4)
        bay = ["bypass"] * bool(i.get("fail_open")) + ["fanout"] * (q > 1)
        by = "flags " + ",".join(bay) + " " if bay else ""
        o += ["  # Yalnız kabul edilen trafik buraya ulaşır; Suricata 'bypass' dediği akışı işaretler.",
              "  chain ips {", "    type filter hook forward priority filter + 10; policy accept;",
              "    ct mark & 0x1 == 0x1 accept", f"    counter queue {by}to 0{'-' + str(q-1) if q > 1 else ''}", "  }",
              "  chain ips_isaret {", "    type filter hook forward priority filter + 20; policy accept;",
              "    meta mark & 0x1 == 0x1 ct mark set ct mark | 0x1", "  }"]
    # ---- NAT
    o += ["  chain nat_giris {", "    type nat hook prerouting priority dstnat; policy accept;"]
    if P:
        for a, b in ((80, 8080), (443, 8443)):
            o.append(f"    iifname {P} ip daddr {m.portal()} tcp dport {a} redirect to :{b}")
    if L:
        o.append(f"    iifname {L} ip saddr != @oturumlu {muaf}ip daddr != {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }} tcp dport 80 redirect to :8080")
    for p in liste(c["nat"].get("port_forwards")):
        h = f'ip daddr {p["external_ip"]}' if p.get("external_ip") else f"iifname {D} fib daddr type local"
        k = m.aglar(p.get("source", "any"), "")
        for e in _portlar(m.servisler(p["service"], "")):
            o.append(f'    {h} {"ip saddr " + _kume(k) + " " if k else ""}{e} dnat ip to {p["to"]}{":" + str(p["to_port"]) if p.get("to_port") else ""}')
    for s in liste(c["nat"].get("static")):
        o.append(f'    ip daddr {s["external_ip"]} dnat ip to {s["internal_ip"]}')
    o += ["  }", "  chain nat_cikis {", "    type nat hook postrouting priority srcnat; policy accept;"]
    for s in liste(c["nat"].get("static")):
        o.append(f'    oifname {D} ip saddr {s["internal_ip"]} snat ip to {s["external_ip"]}')
    if I and any(p.get("external_ip") for p in liste(c["nat"].get("port_forwards"))):
        o.append(f"    iifname {I} oifname {I} ct status dnat masquerade")
    mz = ifs(liste(c["nat"].get("masquerade")))
    if mz:
        vip = next((x.split("/")[0] for k, x in ha["vips"].items() if m.dis_mi(next(i["zone"] for i in m.arayuzler() if i["name"] == k))), None) if ha else None
        h = c["nat"].get("pool") or vip
        o.append(f"    iifname {mz} oifname {D} " + (f"snat ip to {h} persistent" if h else "masquerade"))
    o += ["  }", "}", ""]
    return "\n".join(o)


def acil_nft(m):
    """Asıl kurallar yüklenemezse: her şey kapalı, yalnız yönetim bölgesinden SSH/panel."""
    d = [x for z, a in m.c["zones"].items() if "ssh" in liste(a.get("services")) for x in m.bolge_aygitlari(z)]
    k = ", ".join(f'"{x}"' for x in d)
    return URETILDI + f"""table inet bozkurt
delete table inet bozkurt
table inet bozkurt {{
  chain giris {{
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    iifname {{ {k} }} tcp dport {{ 22, 9090 }} accept
  }}
  chain iletim {{ type filter hook forward priority filter; policy drop; }}
}}
"""


def hat_onceligi(m, i):
    """Küçük olan tercih edilir; yazılmamışsa dosyadaki sıra geçerlidir"""
    return i.get("metric", 100 * (1 + [x["name"] for x in m.arayuzler(True)].index(i["name"])))


def networkd(m):
    c, d = m.c, {}
    P = "/etc/systemd/network/"
    if m.portal():
        d[f"{P}10-bozkurt-portal.netdev"] = f"{URETILDI}[NetDev]\nName=bzkportal\nKind=dummy\n"
        d[f"{P}20-bozkurt-portal.network"] = f"{URETILDI}[Match]\nName=bzkportal\n\n[Network]\nAddress={m.portal()}/32\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n"
    vlanlar = {}
    for i in c["interfaces"]:
        if "vlan" in i:
            vlanlar.setdefault(i["parent"], []).append(m.aygit(i))
    for i in c["interfaces"]:
        a = m.aygit(i)
        if i.get("bond"):
            d[f"{P}10-bozkurt-{a}.netdev"] = f"{URETILDI}[NetDev]\nName={a}\nKind=bond\n\n[Bond]\nMode=802.3ad\nTransmitHashPolicy=layer3+4\nMIIMonitorSec=100ms\nLACPTransmitRate=fast\n"
            for b in i["bond"]:
                d[f"{P}15-bozkurt-{b}.network"] = f"{URETILDI}[Match]\nName={b}\n\n[Network]\nBond={a}\n"
        if "vlan" in i:
            d[f"{P}10-bozkurt-{a}.netdev"] = f"{URETILDI}[NetDev]\nName={a}\nKind=vlan\n\n[VLAN]\nId={i['vlan']}\n"
        s = f"{URETILDI}[Match]\nName={a}\n\n"
        if i.get("mtu"):
            s += f"[Link]\nMTUBytes={i['mtu']}\n\n"
        s += "[Network]\nIPv6AcceptRA=no\nLinkLocalAddressing=no\nLLMNR=no\nMulticastDNS=no\n"
        s += "".join(f"VLAN={x}\n" for x in vlanlar.get(i["name"], []))
        if i.get("address") == "dhcp":
            s += "DHCP=ipv4\n\n[DHCPv4]\nUseDNS=no\nUseNTP=no\nUseHostname=no\n" + (f"RouteMetric={hat_onceligi(m, i)}\n" if m.dis_mi(i["zone"]) else "")
        elif i.get("address"):
            s += f"Address={i['address']}\n"
            s += "ConfigureWithoutCarrier=yes\n"
            if i.get("gateway"):
                s += f"\n[Route]\nGateway={i['gateway']}\n" + (f"Metric={hat_onceligi(m, i)}\n" if m.dis_mi(i["zone"]) else "")
        for r in liste(c["routing"].get("static")):
            if m.agin_arayuzu(ip.IPv4Address(r["via"])) is i:
                s += f"\n[Route]\nDestination={r['network']}\nGateway={r['via']}\n" + (f"Metric={r['metric']}\n" if "metric" in r else "")
        if c["qos"] and c["qos"]["interface"] == i["name"]:
            s += f"\n[CAKE]\nParent=root\nBandwidth={c['qos']['upload_mbit']}M\nNAT=yes\nPriorityQueueingPreset=diffserv4\nFlowIsolationMode=dual-src-host\n"
        d[f"{P}20-bozkurt-{a}.network"] = s
    for n, t in enumerate(liste(c["vpn"].get("sites")), 1):
        d[f"{P}10-bozkurt-ipsec{n}.netdev"] = f"{URETILDI}[NetDev]\nName=ipsec{n}\nKind=xfrm\nMTUBytes=1400\n\n[Xfrm]\nInterfaceId={n}\nIndependent=yes\n"
        d[f"{P}20-bozkurt-ipsec{n}.network"] = f"{URETILDI}[Match]\nName=ipsec{n}\n\n[Network]\nLinkLocalAddressing=no\nConfigureWithoutCarrier=yes\n" + \
            "".join(f"\n[Route]\nDestination={r}\nScope=link\n" for r in t["remote_networks"])
    return d


def qos_betik(m):
    q = m.c["qos"]
    s = "#!/bin/sh\n" + URETILDI + "tc qdisc del dev ifb-bozkurt root 2>/dev/null\nip link del ifb-bozkurt 2>/dev/null\n"
    if q:
        a = m.aygit(next(i for i in m.c["interfaces"] if i["name"] == q["interface"]))
        s += f"""set -e
modprobe ifb numifbs=0 2>/dev/null || true
ip link add ifb-bozkurt type ifb
ip link set ifb-bozkurt up
tc qdisc del dev {a} ingress 2>/dev/null || true
tc qdisc add dev {a} handle ffff: ingress
tc filter add dev {a} parent ffff: protocol all matchall action mirred egress redirect dev ifb-bozkurt
tc qdisc add dev ifb-bozkurt root cake bandwidth {q['download_mbit']}mbit nat diffserv4 dual-dsthost ingress
"""
    return s + "exit 0\n"


def frr(m):
    r = m.c["routing"]
    o, b = r.get("ospf") or {}, r.get("bgp") or {}
    ad = {i["name"]: m.aygit(i) for i in m.arayuzler()}
    s = f"! Bozkurt tarafından üretildi\nfrr defaults traditional\nhostname {m.c['system']['hostname']}\nlog syslog informational\nservice integrated-vtysh-config\n!\n"
    if o:
        for i in m.arayuzler():
            s += f"interface {m.aygit(i)}\n ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 {o['key']}\nexit\n!\n"
        s += f"router ospf\n ospf router-id {o['router_id']}\n area 0 authentication message-digest\n"
        s += "".join(f" passive-interface {ad[p]}\n" for p in liste(o.get("passive")))
        s += "".join(f" network {k} area {a}\n" for k, a in o["networks"].items()) + "exit\n!\n"
    if b:
        for n, k in enumerate(liste(b.get("neighbors")), 1):
            s += "".join(f"ip prefix-list GELEN{n} seq {j*5} permit {q}\n" for j, q in enumerate(liste(k["accept"]), 1))
        s += "".join(f"ip prefix-list DUYUR seq {j*5} permit {q}\n" for j, q in enumerate(liste(b.get("networks")), 1)) or "ip prefix-list DUYUR seq 5 deny any\n"
        s += f"!\nrouter bgp {b['asn']}\n bgp router-id {b['router_id']}\n"
        for k in liste(b.get("neighbors")):
            s += f" neighbor {k['ip']} remote-as {k['asn']}\n" + (f" neighbor {k['ip']} password {k['password']}\n" if k.get("password") else "")
        s += " !\n address-family ipv4 unicast\n" + "".join(f"  network {k}\n" for k in liste(b.get("networks")))
        for n, k in enumerate(liste(b.get("neighbors")), 1):
            s += f"  neighbor {k['ip']} activate\n  neighbor {k['ip']} prefix-list GELEN{n} in\n  neighbor {k['ip']} prefix-list DUYUR out\n  neighbor {k['ip']} maximum-prefix 100000\n"
        s += " exit-address-family\nexit\n!\n"
    dm = f"""{URETILDI}bgpd={'yes' if b else 'no'}
ospfd={'yes' if o else 'no'}
vtysh_enable=yes
zebra_options="  -A 127.0.0.1 -s 90000000"
mgmtd_options="  -A 127.0.0.1"
bgpd_options="   -A 127.0.0.1"
ospfd_options="  -A 127.0.0.1"
staticd_options="-A 127.0.0.1"
"""
    return s, dm


def unbound(m):
    d = m.c["dns_filter"]
    ics = [i for i in m.arayuzler(False) if "dns" in liste(m.c["zones"][i["zone"]].get("services")) and i["address"] != "dhcp"]
    ha = m.ha()
    s = URETILDI + "server:\n  interface: 127.0.0.1\n"
    for i in ics:
        s += f"  interface: {i['address'].split('/')[0]}\n"
        if ha and i["name"] in ha["vips"]:
            s += f"  interface: {ha['vips'][i['name']].split('/')[0]}\n"
        s += f"  access-control: {ip.IPv4Interface(i['address']).network} allow\n"
    ra = m.c["vpn"].get("remote_access") or {}
    if ra.get("enabled"):
        s += f"  interface: {ip.IPv4Network(ra['pool'])[1]}\n  access-control: {ra['pool']} allow\n"
    s += """  access-control: 127.0.0.0/8 allow
  ip-freebind: yes
  do-ip6: no
  num-threads: 4
  so-reuseport: yes
  msg-cache-slabs: 4
  rrset-cache-slabs: 4
  infra-cache-slabs: 4
  key-cache-slabs: 4
  msg-cache-size: 128m
  rrset-cache-size: 256m
  outgoing-range: 4096
  num-queries-per-thread: 2048
  prefetch: yes
  log-local-actions: yes
  hide-identity: yes
  hide-version: yes
  harden-glue: yes
  harden-dnssec-stripped: yes
  qname-minimisation: yes
  ratelimit: 2000
  ip-ratelimit: 500
  tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt
  private-address: 10.0.0.0/8
  private-address: 172.16.0.0/12
  private-address: 192.168.0.0/16
"""
    s += f'  private-domain: "{m.c["system"].get("domain", "yerel.lan")}"\n'
    for a in d.get("internal") or {}:
        s += f'  private-domain: "{a}"\n  domain-insecure: "{a}"\n'
    izin = {x.lower() for x in liste(d.get("allowed"))}
    s += "".join(f'  local-zone: "{a}." transparent\n' for a in sorted(izin))
    P = m.portal()
    for a in liste(d.get("blocked")):
        if a.lower() not in izin:       # uyarı sayfası açıksa yasak site oraya gider
            s += f'  local-zone: "{a.lower()}." redirect\n  local-data: "{a.lower()}. 60 IN A {P}"\n' if P else f'  local-zone: "{a.lower()}." always_nxdomain\n'
    if P:
        s += f'  local-zone: "{m.portal_adi()}." redirect\n  local-data: "{m.portal_adi()}. 60 IN A {P}"\n'
    s += '  include: "/etc/unbound/bozkurt/alan*.conf"\n'
    s += "remote-control:\n  control-enable: yes\n  control-interface: /run/unbound.ctl\n  control-use-cert: no\n"
    for a, v in (d.get("internal") or {}).items():
        s += f'forward-zone:\n  name: "{a}."\n' + "".join(f"  forward-addr: {q}\n" for q in liste(v))
    if d.get("forwarders"):
        tls = all(f.get("tls_name") for f in d["forwarders"])
        s += f'forward-zone:\n  name: "."\n  forward-tls-upstream: {"yes" if tls else "no"}\n'
        s += "".join(f"  forward-addr: {f['ip']}" + (f"@853#{f['tls_name']}" if tls else "") + "\n" for f in d["forwarders"])
    return s


def kea(m):
    ha, sb, ifl = m.ha(), [], []
    for n, i in enumerate((i for i in m.arayuzler() if i.get("dhcp")), 1):
        a = ip.IPv4Interface(i["address"])
        g = ha["vips"][i["name"]].split("/")[0] if ha and i["name"] in ha["vips"] else str(a.ip)
        dh = i["dhcp"]
        ifl.append(m.aygit(i))
        sb.append({"id": i.get("vlan", 5000 + n), "subnet": str(a.network), "interface": m.aygit(i), "valid-lifetime": dh.get("lease", 28800),
                   "pools": [{"pool": dh["range"].replace("-", " - ")}],
                   "option-data": [{"name": "routers", "data": g}, {"name": "domain-name-servers", "data": ", ".join(map(str, liste(dh.get("dns")))) or g},
                                   {"name": "ntp-servers", "data": g}, {"name": "domain-name", "data": m.c["system"].get("domain", "yerel.lan")}],
                   "reservations": [{"hw-address": k["mac"].lower(), "ip-address": str(k["ip"])} for k in liste(dh.get("reservations"))]})
    return json.dumps({"Dhcp4": {
        "interfaces-config": {"interfaces": ifl, "service-sockets-max-retries": 60, "service-sockets-retry-wait-time": 2000},
        "lease-database": {"type": "memfile", "persist": True, "name": "/var/lib/kea/kea-leases4.csv", "lfc-interval": 3600},
        "authoritative": True, "expired-leases-processing": {"reclaim-timer-wait-time": 10, "hold-reclaimed-time": 3600},
        "subnet4": sb,
        "loggers": [{"name": "kea-dhcp4", "severity": "INFO", "output_options": [{"output": "syslog:local6"}]}]}}, indent=2) + "\n"


def swanctl(m):
    s, g = URETILDI + "connections {\n", "secrets {\n"
    for n, t in enumerate(liste(m.c["vpn"].get("sites")), 1):
        s += f"""  {t['name']} {{
    version = 2
    remote_addrs = {t['remote']}
    proposals = aes256gcm16-prfsha384-ecp384,aes256-sha256-modp2048
    dpd_delay = 15s
    rekey_time = 8h
    keyingtries = 0
    if_id_in = {n}
    if_id_out = {n}
    local {{
      auth = psk
      id = {t['local_id']}
    }}
    remote {{
      auth = psk
      id = {t['remote_id']}
    }}
    children {{
      {t['name']} {{
        local_ts = {','.join(t['local_networks'])}
        remote_ts = {','.join(t['remote_networks'])}
        esp_proposals = aes256gcm16-ecp384,aes256-sha256-modp2048
        rekey_time = 1h
        start_action = trap
        dpd_action = restart
        close_action = trap
      }}
    }}
  }}
"""
        g += f'  ike-{t["name"]} {{\n    id = {t["remote_id"]}\n    secret = "{t["psk"]}"\n  }}\n'
    return s + "}\n" + g + "}\n"


def ocserv(m):
    r = m.c["vpn"].get("remote_access") or {}
    if not r.get("enabled"):
        return None
    n = ip.IPv4Network(r["pool"])
    auth = 'radius[config=/etc/radcli/radiusclient.conf,groupconfig=true]' if r.get("radius") else "plain[passwd=/etc/ocserv/ocpasswd,otp=/etc/ocserv/otp]"
    yol = "".join(f"route = {ip.IPv4Network(q).with_netmask}\n" for q in liste(r.get("routes"))) or "route = default\n"
    return URETILDI + f"""auth = "{auth}"
tcp-port = {r.get('port', 443)}
udp-port = {r.get('port', 443)}
run-as-user = ocserv
run-as-group = ocserv
socket-file = /run/ocserv-socket
isolate-workers = true
use-occtl = true
server-cert = /etc/ocserv/sunucu.crt
server-key = /etc/ocserv/sunucu.key
max-clients = {r.get('max_clients', 500)}
max-same-clients = 2
rate-limit-ms = 50
keepalive = 300
dpd = 60
mobile-dpd = 300
try-mtu-discovery = true
tls-priorities = "NORMAL:%SERVER_PRECEDENCE:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2"
auth-timeout = 120
max-ban-score = 50
ban-reset-time = 1200
cookie-timeout = 300
deny-roaming = false
rekey-time = 86400
rekey-method = ssl
device = vpns
predictable-ips = true
ipv4-network = {n.network_address}
ipv4-netmask = {n.netmask}
dns = {n[1]}
default-domain = {m.c['system'].get('domain', 'yerel.lan')}
cisco-client-compat = true
dtls-legacy = true
{yol}"""


def suricata(m):
    i = m.c["ips"]
    k, sid = URETILDI, 9000001
    for a in liste(i.get("block_domains")):
        a = a.lower()
        k += f'drop tls any any -> any any (msg:"BOZKURT yasak alan {a}"; tls.sni; dotprefix; content:".{a}"; nocase; endswith; classtype:policy-violation; sid:{sid}; rev:1;)\n'
        k += f'drop http any any -> any any (msg:"BOZKURT yasak alan {a}"; http.host; dotprefix; content:".{a}"; endswith; classtype:policy-violation; sid:{sid+1}; rev:1;)\n'
        sid += 2
    for p in liste(i.get("block_protocols")):
        k += f'drop ip any any -> any any (msg:"BOZKURT yasak protokol {p}"; app-layer-protocol:{p}; classtype:policy-violation; sid:{sid}; rev:1;)\n'
        sid += 1
    ev = "[" + ",".join(m.ic_aglar() or ["10.0.0.0/8"]) + "]"
    q = i.get("queues", 4)
    ortam = (f"BZK_KUYRUK={' '.join('-q ' + str(n) for n in range(q))}\nBZK_EV={ev}\nBZK_FAILOPEN={'yes' if i.get('fail_open') else 'no'}\n")
    return k, ortam


def keepalived(m):
    h = m.ha()
    if not h:
        return None
    dev = {i["name"]: m.aygit(i) for i in m.arayuzler()}
    s = f"# Bozkurt tarafından üretildi\nglobal_defs {{\n  router_id {m.c['system']['hostname']}\n  enable_script_security\n  script_user root\n}}\n"
    ins = ""
    for n, (k, v) in enumerate(h["vips"].items(), 1):
        ins += f"""vrrp_instance BZK{n} {{
  state BACKUP
  interface {dev[k]}
  virtual_router_id {100 + n}
  priority {150 if h['role'] == 'primary' else 100}
  advert_int 1
  authentication {{
    auth_type PASS
    auth_pass {h['password']}
  }}
  virtual_ipaddress {{
    {v}
  }}
}}
"""
    uy = " ".join(f"BZK{n}" for n in range(1, len(h["vips"]) + 1))
    s += f"""vrrp_sync_group BOZKURT {{
  group {{
    {uy}
  }}
  notify_master "/usr/local/lib/bozkurt/ha-durum.sh master"
  notify_backup "/usr/local/lib/bozkurt/ha-durum.sh backup"
  notify_fault "/usr/local/lib/bozkurt/ha-durum.sh fault"
}}
"""
    return s + ins


def conntrackd(m):
    h = m.ha()
    if not h:
        return None
    i = next(i for i in m.arayuzler() if i["name"] == h["interface"])
    ben = i["address"].split("/")[0]
    yok = ["127.0.0.1", ben, h["peer"]] + [x["address"].split("/")[0] for x in m.arayuzler() if x["address"] != "dhcp"]
    return f"""# Bozkurt tarafından üretildi
Sync {{
  Mode FTFW {{
    DisableExternalCache Off
    StartupResync yes
  }}
  UDP {{
    IPv4_address {ben}
    IPv4_Destination_Address {h['peer']}
    Port 3780
    Interface {m.aygit(i)}
    SndSocketBuffer 24985600
    RcvSocketBuffer 24985600
    Checksum on
  }}
}}
General {{
  Systemd on
  HashSize 262144
  HashLimit 4194304
  LogFile off
  Syslog on
  LockFile /var/lock/conntrack.lock
  UNIX {{
    Path /var/run/conntrackd.ctl
  }}
  NetlinkBufferSize 16777216
  NetlinkBufferSizeMaxGrowth 67108864
  Filter From Userspace {{
    Protocol Accept {{
      TCP
      UDP
    }}
    Address Ignore {{
{"".join(f"      IPv4_address {a}{chr(10)}" for a in dict.fromkeys(yok))}    }}
  }}
}}
"""


def chrony(m):
    n = liste(m.c["system"].get("ntp")) or ["0.tr.pool.ntp.org", "1.tr.pool.ntp.org"]
    izin = "".join(f"allow {ip.IPv4Interface(i['address']).network}\n" for i in m.arayuzler(False)
                   if i["address"] != "dhcp" and "ntp" in liste(m.c["zones"][i["zone"]].get("services")))
    return URETILDI + "".join(f"server {x} iburst\n" for x in n) + f"driftfile /var/lib/chrony/chrony.drift\nmakestep 1.0 3\nrtcsync\n{izin}"


KAYITLAR = (("dhcp", '$programname startswith "kea-dhcp4" or $syslogfacility-text == "local6"'),
            ("vpn", '$programname startswith "ocserv" or $programname startswith "charon"'),
            ("dns", '$programname == "unbound"'),
            ("yonetim", '$programname == "bozkurt" or $programname startswith "sshd" or $programname startswith "cockpit"'))


def rsyslog(m):
    u = m.c["logging"].get("remote_syslog")
    s = URETILDI + ':msg, contains, "BZK-" action(type="omfile" file="/var/log/bozkurt/duvar.log" fileCreateMode="0640")\n'
    for ad, kosul in KAYITLAR:
        s += f'if {kosul} then action(type="omfile" file="/var/log/bozkurt/{ad}.log" fileCreateMode="0640")\n'
    if u:
        a, _, p = str(u).partition(":")
        s += f'*.* action(type="omfwd" target="{a}" port="{p}" protocol="tcp" queue.type="LinkedList" queue.size="100000" queue.filename="bozkurt" queue.maxDiskSpace="1g" queue.saveOnShutdown="on" action.resumeRetryCount="-1")\n'
    return s + ':msg, contains, "BZK-" stop\n'


def logrotate(m):
    g = m.c["logging"].get("retention_days", 730)
    ortak = f"""  daily
  rotate {g}
  dateext
  dateformat -%Y%m%d
  compress
  missingok
  notifempty
"""
    return URETILDI + f"""/var/log/bozkurt/duvar.log /var/log/bozkurt/dhcp.log /var/log/bozkurt/vpn.log /var/log/bozkurt/dns.log /var/log/bozkurt/yonetim.log {{
{ortak}  create 0640
  sharedscripts
  postrotate
    systemctl kill -s HUP rsyslog.service 2>/dev/null || true
  endscript
}}
# Bu dosyayı ulogd kendi kullanıcısıyla yazar
/var/log/bozkurt/oturum.log {{
{ortak}  create 0640
  postrotate
    systemctl kill -s HUP ulogd2.service 2>/dev/null || true
  endscript
}}
"""


def hepsi(m):
    """yol -> (içerik, izin)"""
    G = "/etc/bozkurt/uretilen/"
    fr, dm = frr(m)
    sk, so = suricata(m)
    d = {G + "bozkurt.nft": (nftables(m), 0o600), G + "acil.nft": (acil_nft(m), 0o600), G + "qos.sh": (qos_betik(m), 0o700),
         G + "bozkurt.rules": (sk, 0o644), G + "suricata.env": (so, 0o644),
         "/etc/frr/frr.conf": (fr, 0o640), "/etc/frr/daemons": (dm, 0o640),
         "/etc/unbound/unbound.conf.d/bozkurt.conf": (unbound(m), 0o644),
         "/etc/kea/kea-dhcp4.conf": (kea(m), 0o644),
         "/etc/swanctl/conf.d/bozkurt.conf": (swanctl(m), 0o600),
         "/etc/chrony/chrony.conf": (chrony(m), 0o644),
         "/etc/rsyslog.d/10-bozkurt.conf": (rsyslog(m), 0o644),
         "/etc/logrotate.d/bozkurt": (logrotate(m), 0o644)}
    for y, x in networkd(m).items():
        d[y] = (x, 0o644)
    n = m.c["logging"].get("netflow_collector")
    if n:
        dis = m.aygit(m.arayuzler(True)[0])
        d[G + "netflow.env"] = (f"BZK_IF={dis}\nBZK_HEDEF={n}\n", 0o644)
    for y, x in (("/etc/ocserv/ocserv.conf", ocserv(m)), ("/etc/keepalived/keepalived.conf", keepalived(m)), ("/etc/conntrackd/conntrackd.conf", conntrackd(m))):
        if x:
            d[y] = (x, 0o600)
    return d
