"use strict";
/* Kayıtlardan gelen metinleri saldırgan belirleyebilir: yalnız textContent kullanılır. */
const $ = id => document.getElementById(id);
const calistir = (a, giris) => {
    const p = cockpit.spawn(["/usr/local/sbin/bozkurt", ...a], { superuser: "require", err: "message" });
    p.input(giris === undefined ? "" : giris);
    return p;
};
const api = async (ad, g = {}) => JSON.parse(await calistir(["api", ad], JSON.stringify(g)));
const sayi = n => Number(n).toLocaleString("tr-TR");
const tarih = s => s ? new Date(s * 1000).toLocaleString("tr-TR") : "-";
const bayt = n => { const b = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return n.toLocaleString("tr-TR", { maximumFractionDigits: 1 }) + " " + b[i]; };
const el = (ad, metin, sinif) => { const e = document.createElement(ad); if (metin !== undefined) e.textContent = metin; if (sinif) e.className = sinif; return e; };
const dugme = (ad, f, etiket) => { const b = el("button", ad); b.type = "button"; if (etiket) { b.title = etiket; b.setAttribute("aria-label", etiket); } b.addEventListener("click", f); return b; };
const dizi = x => Array.isArray(x) ? x : x === undefined || x === null || x === "" ? [] : [x];
const ayir = s => s.split(/[,\n]/).map(x => x.trim()).filter(Boolean);
const ISLEM = { permit: "İzin", deny: "Engelle", reject: "Reddet" };
const GUN = [["Monday", "Pzt"], ["Tuesday", "Sal"], ["Wednesday", "Çar"], ["Thursday", "Per"], ["Friday", "Cum"], ["Saturday", "Cmt"], ["Sunday", "Paz"]];
let A = null;      // aday ayar ve yardımcı bilgiler

function tablo(id, basliklar, satirlar, bos) {
    const r = el("tr");
    basliklar.forEach(b => r.append(el("th", b[0], b[1])));
    const s = satirlar.map(x => {
        const tr = el("tr", undefined, x.sinif), h = x.h || x;
        h.forEach((v, i) => {
            const td = el("td", undefined, (v && v.s) || basliklar[i][1]);
            const m = v && v.m !== undefined ? v.m : v;
            (Array.isArray(m) ? m : [m]).forEach(p => td.append(p instanceof Node ? p : String(p === null || p === undefined ? "" : p)));
            tr.append(td);
        });
        return tr;
    });
    if (!s.length) { const tr = el("tr"), td = el("td", bos || "Kayıt yok", "soluk"); td.colSpan = basliklar.length; tr.append(td); s.push(tr); }
    $(id).replaceChildren(r, ...s);
}

const ileti = (m, kotu) => { $("ileti").textContent = m || ""; $("ileti").className = kotu ? "kotu" : "iyi"; };
async function is(d, f, tamam) {
    d.disabled = true;
    try { const c = await f(); ileti(tamam || c); } catch (e) { ileti(e.message || String(e), true); }
    d.disabled = false; yenile();
}

/* ---- form üretici: [ad, etiket, tür, {yardim, secenek, deger}] */
function alanlar(kap, liste) {
    const oku = {};
    kap.replaceChildren(...liste.map(([ad, etiket, tur, o = {}]) => {
        const d = el("div", undefined, "alan" + (tur === "kutu" ? " kutucuk" : "")), id = `${kap.id}-${ad}`;
        const l = el(tur === "coklu" ? "span" : "label", tur === "kutu" ? undefined : etiket, tur === "coklu" ? "et" : undefined);
        if (tur === "coklu") {
            const k = el("div", undefined, "coklu"); k.setAttribute("role", "group"); k.setAttribute("aria-label", etiket);
            const kutular = o.secenek.map(([v, t]) => { const y = el("label"), c = el("input"); c.type = "checkbox"; c.value = v; c.checked = dizi(o.deger).includes(v); y.append(c, t); k.append(y); return c; });
            oku[ad] = () => kutular.filter(c => c.checked).map(c => c.value);
            d.append(l, k);
        } else {
            const g = el(tur === "secim" ? "select" : tur === "metin" ? "textarea" : "input"); g.id = id; l.htmlFor = id;
            if (tur === "secim") o.secenek.forEach(([v, t]) => { const x = el("option", t); x.value = v; g.append(x); });
            if (tur === "kutu") { g.type = "checkbox"; g.checked = !!o.deger; l.append(g, etiket); d.append(l); oku[ad] = () => g.checked; }
            else {
                if (tur === "sayi") g.type = "number"; else if (tur === "parola") { g.type = "password"; g.autocomplete = "new-password"; } else if (tur === "saat") g.type = "time";
                if (o.deger !== undefined && o.deger !== null) g.value = Array.isArray(o.deger) ? o.deger.join(tur === "metin" ? "\n" : ", ") : o.deger;
                if (o.ornek) g.placeholder = o.ornek;
                if (tur === "metin") g.rows = o.satir || 3;
                if (o.degisince) g.addEventListener("change", () => o.degisince(g.value));
                oku[ad] = () => tur === "sayi" ? (g.value === "" ? undefined : Number(g.value)) : g.value.trim();
                d.append(l, g);
            }
        }
        if (o.yardim) d.append(el("small", o.yardim));
        return d;
    }));
    return () => Object.fromEntries(Object.entries(oku).map(([k, f]) => [k, f()]));
}
function form(id, liste, dugmeAdi, kaydet, ek = []) {
    const f = $(id), kap = el("div"), d = el("div", undefined, "dugmeler"), b = el("button", dugmeAdi);
    kap.id = id + "-a"; if (f.classList.contains("satir")) kap.className = "satir";
    const oku = alanlar(kap, liste);
    d.append(b, ...ek); f.replaceChildren(kap, d);
    f.onsubmit = e => { e.preventDefault(); is(b, () => kaydet(oku())); };
    return oku;
}
function pencere(baslik, liste, kaydet, tamam = "Kaydet") {
    $("p-baslik").textContent = baslik; $("p-hata").textContent = "";
    const oku = liste ? alanlar($("p-icerik"), liste) : null;
    $("p-tamam").hidden = !kaydet; $("p-tamam").textContent = tamam;
    $("p-form").onsubmit = async e => {
        e.preventDefault(); if (!kaydet) return;
        $("p-tamam").disabled = true;
        try { await kaydet(oku ? oku() : null); $("pencere").close(); ileti("Kaydedildi. Etkin olması için uygulayın."); yenile(); } catch (x) { $("p-hata").textContent = x.message || String(x); }
        $("p-tamam").disabled = false;
    };
    $("pencere").showModal();
}
$("p-iptal").addEventListener("click", () => $("pencere").close());

/* ---- aday ayar */
async function yukle() { A = await api("ayar"); cizAyar(); }
async function degistir(f) { const c = structuredClone(A.ayar); f(c); await api("kaydet", { ayar: c }); await yukle(); }
const temiz = o => { Object.keys(o).forEach(k => { const v = o[k]; if (v === undefined || v === "" || v === false || (Array.isArray(v) && !v.length)) delete o[k]; }); return o; };
const tekil = l => l.length === 1 ? l[0] : l;
const bolgeler = (hepsi) => [...(hepsi ? [["any", "Hepsi"]] : []), ...Object.keys(A.ayar.zones).map(z => [z, z])];

function kuralPenceresi(r, yeni) {
    const z = r.schedule || {};
    pencere(yeni ? "Yeni kural" : `Kural ${r.id}`, [
        ["id", "Sıra numarası", "sayi", { deger: r.id, yardim: "Küçük numara önce uygulanır." }], ["name", "Ad", "yazi", { deger: r.name }],
        ["action", "İşlem", "secim", { deger: r.action || "permit", secenek: [["permit", "İzin ver"], ["deny", "Engelle (sessizce)"], ["reject", "Reddet (karşıya bildir)"]] }],
        ["from", "Nereden", "coklu", { deger: dizi(r.from || "any"), secenek: bolgeler(true) }], ["to", "Nereye", "coklu", { deger: dizi(r.to || "any"), secenek: bolgeler(true) }],
        ["users", "Kullanıcılar", "yazi", { deger: r.users, yardim: "Virgülle ayırın. Boşsa herkes. Kullanıcı girişi açık olmalı." }], ["groups", "Gruplar", "yazi", { deger: r.groups, yardim: "Etki alanı ya da yerel grup adları." }],
        ["source", "Kaynak adres", "yazi", { deger: r.source, ornek: "hepsi", yardim: "IP, ağ (10.0.0.0/24), aralık ya da nesne adı." }], ["destination", "Hedef adres", "yazi", { deger: r.destination, ornek: "hepsi" }],
        ["service", "Servis", "yazi", { deger: r.service, ornek: "hepsi", yardim: "Hazır adlar: " + A.servisler.join(", ") + ". Ya da tcp/8443, udp/5000-6000." }],
        ["gun", "Günler", "coklu", { deger: dizi(z.days), secenek: GUN, yardim: "İşaretlenmezse her gün." }], ["bas", "Başlangıç saati", "saat", { deger: z.start }], ["bit", "Bitiş saati", "saat", { deger: z.end }],
        ["log", "Kaydet", "kutu", { deger: r.log }], ["alert", "Engellenen denemeyi ihlal say ve yöneticiyi uyar", "kutu", { deger: r.alert }], ["disabled", "Kapalı", "kutu", { deger: r.disabled }]
    ], v => degistir(c => {
        const h = l => l.includes("any") || !l.length ? "any" : tekil(l);
        const s = temiz({ days: v.gun, start: v.bas, end: v.bit });
        const k = temiz({ id: v.id, name: v.name, from: h(v.from), to: h(v.to), users: ayir(v.users), groups: ayir(v.groups), source: tekil(ayir(v.source)), destination: tekil(ayir(v.destination)),
            service: tekil(ayir(v.service)), action: v.action, log: v.log, alert: v.alert, disabled: v.disabled, schedule: Object.keys(s).length ? s : undefined });
        if (!yeni) c.rules = c.rules.filter(x => x.id !== r.id);
        if (c.rules.some(x => x.id === k.id)) throw new Error(`${k.id} numaralı kural zaten var`);
        c.rules.push(k);
    }));
}
const goster = x => dizi(x).join(", ") || "hepsi";
function cizKurallar() {
    const R = A.ayar.rules, b = {};
    A.bulgular.forEach(x => { if (x.kural && x.onem !== "bilgi") (b[x.kural] = b[x.kural] || []).push(x); });
    const tasi = (i, j) => is($("b-kural"), () => degistir(c => { const t = c.rules[i].id; c.rules[i].id = c.rules[j].id; c.rules[j].id = t; }), "Sıra değişti. Etkin olması için uygulayın.");
    tablo("t-kur", [["No"], ["Ad", "uzun"], ["İşlem"], ["Nereden → nereye"], ["Kim"], ["Kaynak → hedef", "uzun"], ["Servis", "uzun"], ["İsabet", "sayi"], [""]], R.map((r, i) => ({
        sinif: r.disabled ? "kapali" : "", h: [r.id,
            { m: [el("span", r.name || "(adsız)"), ...(r.schedule ? [el("span", `${dizi(r.schedule.days).map(g => (GUN.find(x => x[0] === g) || [g, g])[1]).join(" ")} ${r.schedule.start || ""}${r.schedule.end ? "-" + r.schedule.end : ""}`, "not soluk")] : []), ...(b[r.id] || []).map(x => el("span", `${x.baslik}: ${x.aciklama}`, "not " + (x.onem === "hata" ? "kotu" : "uy")))] },
            { m: ISLEM[r.action] + (r.alert ? " + uyar" : ""), s: r.action === "permit" ? "iyi" : "kotu" }, `${goster(r.from === "any" ? "" : r.from)} → ${goster(r.to === "any" ? "" : r.to)}`,
            [...dizi(r.users), ...dizi(r.groups).map(g => g + " (grup)")].join(", ") || "herkes", `${goster(r.source)} → ${goster(r.destination)}`, goster(r.service), sayi(A.sayac[r.id] || 0),
            { m: [dugme("Düzenle", () => kuralPenceresi(r)), dugme("↑", () => tasi(i, i - 1), "Yukarı taşı"), dugme("↓", () => tasi(i, i + 1), "Aşağı taşı"),
                dugme(r.disabled ? "Aç" : "Kapat", e => is(e.target, () => degistir(c => { c.rules[i].disabled = !r.disabled; temiz(c.rules[i]); }), "Kaydedildi. Etkin olması için uygulayın.")),
                dugme("Sil", e => is(e.target, () => degistir(c => { c.rules.splice(i, 1); }), `Kural ${r.id} silindi. Etkin olması için uygulayın.`))].filter((_, n) => !(n === 1 && i === 0) && !(n === 2 && i === R.length - 1)) , s: "eylem" }]
    })), "Kural yok; bütün geçişler kapalı");
    const say = o => A.bulgular.filter(x => x.onem === o).length;
    $("analiz-ozet").textContent = A.bulgular.length ? `${say("hata")} hata, ${say("uyari")} uyarı, ${say("bilgi")} bilgi` : "Sorun bulunmadı.";
    tablo("t-ana", [["Önem"], ["Kural"], ["Bulgu"], ["Açıklama", "uzun"]], A.bulgular.map(x => [{ m: { hata: "Hata", uyari: "Uyarı", bilgi: "Bilgi" }[x.onem], s: { hata: "kotu", uyari: "uy", bilgi: "soluk" }[x.onem] }, x.kural || "NAT", x.baslik, x.aciklama]), "Sorun bulunmadı");
    const pf = dizi((A.ayar.nat || {}).port_forwards);
    tablo("t-pf", [["Ad"], ["Dış adres"], ["Servis"], ["İç hedef"], ["Kimlere açık"], [""]], pf.map((p, i) => [p.name, p.external_ip || "dış hat", goster(p.service), p.to + (p.to_port ? ":" + p.to_port : ""), p.source ? goster(p.source) : { m: "Herkese", s: "uy" }, { m: [dugme("Düzenle", () => yonlendirPenceresi(p, i)), dugme("Sil", e => is(e.target, () => degistir(c => { c.nat.port_forwards.splice(i, 1); }), "Silindi. Etkin olması için uygulayın."))] }]), "Yönlendirme yok");
}
function yonlendirPenceresi(p, i) {
    pencere(i === undefined ? "Port yönlendirme ekle" : p.name, [["name", "Ad", "yazi", { deger: p.name, yardim: "Boşluksuz, örnek: web" }], ["external_ip", "Dış adres", "yazi", { deger: p.external_ip, ornek: "dış hattın adresi" }], ["service", "Servis", "yazi", { deger: p.service, ornek: "https ya da tcp/8443" }],
        ["to", "İç sunucu adresi", "yazi", { deger: p.to }], ["to_port", "İç port", "sayi", { deger: p.to_port, yardim: "Boşsa aynı port." }], ["source", "Kimlere açık", "yazi", { deger: p.source, ornek: "herkese", yardim: "Dış IP ya da ağ yazarak sınırlayın." }]],
    v => degistir(c => { const y = temiz({ ...v, service: tekil(ayir(v.service)), source: ayir(v.source) }); c.nat.port_forwards = dizi(c.nat.port_forwards); if (i === undefined) c.nat.port_forwards.push(y); else c.nat.port_forwards[i] = y; }));
}
$("b-yonlendir").addEventListener("click", () => yonlendirPenceresi({}));
$("b-kural").addEventListener("click", () => kuralPenceresi({ id: Math.floor(Math.max(190, ...A.ayar.rules.map(r => r.id)) / 10) * 10 + 10 }, true));
$("b-numara").addEventListener("click", e => is(e.target, () => degistir(c => { c.rules.forEach((r, i) => { r.id = (i + 1) * 10; }); }), "Kurallar 10'ar numaralandı. Etkin olması için uygulayın."));
$("b-ornek").addEventListener("click", () => {
    const k = $("p-icerik"); let grup = "";
    pencere("Örnek kurallar", null, null);
    k.replaceChildren(...A.ornekler.flatMap(o => {
        const d = el("div", undefined, "ornek"), y = el("div"); y.append(el("b", o.title), el("small", o.description));
        d.append(y, dugme("Ekle", async e => { e.target.disabled = true; try { const s = await api("ornek", { id: o.id }); $("pencere").close(); await yukle(); ileti(`Kural ${s.no} eklendi. Değerlerini kurumunuza göre düzenleyip uygulayın.`); kuralPenceresi(A.ayar.rules.find(r => r.id === s.no)); } catch (x) { $("p-hata").textContent = x.message; e.target.disabled = false; } }));
        const b = o.category !== grup ? [el("h2", grup = o.category)] : []; return [...b, d];
    }));
});

/* ---- ağ */
function arayuzPenceresi(i, dis) {
    const n = A.ayar.interfaces, yeni = !i.name, vl = !dis && (yeni || "vlan" in i), z = i.dhcp || {};
    const kart = [...new Set([i.device, ...A.kartlar].filter(Boolean))].map(k => [k, k]);
    const ust = n.filter(x => !("vlan" in x) && x.name !== i.name).map(x => [x.name, `${x.name} (${x.device})`]);
    const bol = Object.entries(A.ayar.zones).filter(([, o]) => !!(o || {}).external === !!dis).map(([k]) => [k, k]).filter(([k]) => k !== "vpn");
    const tur = dis && "vlan" in i;
    pencere(yeni ? (dis ? "İnternet hattı ekle" : "VLAN ekle") : i.name, [
        ["name", "Ad", "yazi", { deger: i.name, yardim: "Boşluksuz, örnek: " + (dis ? "hat2" : "personel5") }],
        ...(vl || tur ? [["parent", "Bağlı olduğu kart", "secim", { deger: i.parent || "lan", secenek: ust }], ["vlan", "VLAN numarası", "sayi", { deger: i.vlan }]] : [["device", "Ağ kartı", "secim", { deger: i.device, secenek: kart.length ? kart : [["", "Kart bulunamadı"]] }]]),
        ["zone", "Bölge", "secim", { deger: i.zone || "", secenek: [...(dis || vl ? [] : [["", "Yok (yalnız trunk)"]]), ...bol] }],
        ["address", "Adres", "yazi", { deger: i.address, ornek: dis ? "dhcp ya da 203.0.113.2/29" : "10.10.16.1/22" }],
        ...(dis ? [["gateway", "Ağ geçidi", "yazi", { deger: i.gateway, yardim: "Sabit adres kullanılıyorsa." }], ["metric", "Öncelik", "sayi", { deger: i.metric, yardim: "Küçük olan asıl hattır. Boşsa listedeki sıra geçerlidir." }], ["check", "Yoklama adresleri", "yazi", { deger: i.check, ornek: "9.9.9.9, 1.1.1.1", yardim: "Hiçbiri yanıt vermezse hat kesik sayılır." }]]
            : [["range", "DHCP aralığı", "yazi", { deger: z.range, ornek: "10.10.16.20-10.10.19.250", yardim: "Boşsa adres dağıtılmaz." }], ["lease", "DHCP süresi (saniye)", "sayi", { deger: z.lease }], ["dns", "DHCP DNS sunucuları", "yazi", { deger: z.dns, yardim: "Boşsa duvarın kendisi." }]]),
        ["mtu", "MTU", "sayi", { deger: i.mtu }]
    ], v => degistir(c => {
        const y = temiz({ ...i, ...v, check: ayir(v.check || ""), dhcp: v.range ? temiz({ ...z, range: v.range.replace(/\s/g, ""), lease: v.lease, dns: ayir(v.dns) }) : undefined });
        ["range", "lease", "dns"].forEach(k => delete y[k]);
        const k = c.interfaces.findIndex(x => x.name === i.name);
        if (yeni) c.interfaces.push(y); else c.interfaces[k] = y;
        if (!yeni && y.name !== i.name) c.interfaces.forEach(x => { if (x.parent === i.name) x.parent = y.name; });
    }));
}
function cizAg() {
    const n = A.ayar.interfaces, dis = i => i.zone && (A.ayar.zones[i.zone] || {}).external, hat = (D && D.hatlar) || {};
    const sil = i => dugme("Sil", e => is(e.target, () => degistir(c => { c.interfaces = c.interfaces.filter(x => x.name !== i.name); }), `${i.name} silindi. Etkin olması için uygulayın.`));
    const aygit = i => "vlan" in i ? `VLAN ${i.vlan} (${i.parent})` : i.device;
    tablo("t-wan", [["Ad"], ["Aygıt"], ["Adres"], ["Ağ geçidi"], ["Öncelik", "sayi"], ["Durum"], [""]], n.filter(dis).map((i, x) => [i.name, aygit(i), i.address, i.gateway || (i.address === "dhcp" ? "otomatik" : "-"), i.metric || 100 * (x + 1), hat[i.name] ? { m: hat[i.name].calisiyor ? "Çalışıyor" : "KESİK", s: hat[i.name].calisiyor ? "iyi" : "kotu" } : "-", { m: [dugme("Düzenle", () => arayuzPenceresi(i, true)), sil(i)] }]));
    tablo("t-vlan", [["Ad"], ["Aygıt"], ["Bölge"], ["Adres"], ["DHCP"], [""]], n.filter(i => !dis(i)).map(i => [i.name, aygit(i), i.zone || "trunk", i.address || "-", (i.dhcp || {}).range || "kapalı", { m: [dugme("Düzenle", () => arayuzPenceresi(i, false)), sil(i)] }]));
    const mas = dizi(A.ayar.nat.masquerade);
    tablo("t-bolge", [["Bölge"], ["Tür"], ["Duvara açık servisler", "uzun"], ["NAT"], [""]], Object.entries(A.ayar.zones).map(([z, o]) => [z, (o || {}).external ? "dış" : "iç", dizi((o || {}).services).join(", ") || "-", mas.includes(z) ? "var" : "-", { m: [dugme("Düzenle", () => bolgePenceresi(z, o || {})), dugme("Sil", e => is(e.target, () => degistir(c => { delete c.zones[z]; c.nat.masquerade = dizi(c.nat.masquerade).filter(x => x !== z); }), `${z} silindi. Etkin olması için uygulayın.`))] }]));
}
function bolgePenceresi(z, o) {
    pencere(z || "Bölge ekle", [...(z ? [] : [["ad", "Ad", "yazi", { yardim: "Boşluksuz" }]]), ["external", "İnternet tarafı (dış)", "kutu", { deger: o.external }], ["nat", "İnternete çıkarken adresi çevir (NAT)", "kutu", { deger: dizi(A.ayar.nat.masquerade).includes(z) }],
        ["services", "Duvarın kendisine açık servisler", "coklu", { deger: dizi(o.services), secenek: A.yerel_servisler.map(s => [s, s]), yardim: "ssh ve panel yalnız yönetim ağında açık olmalı." }]],
    v => degistir(c => { const ad = z || v.ad; if (!z && c.zones[ad]) throw new Error("Bu bölge zaten var"); c.zones[ad] = temiz({ ...o, external: v.external, services: v.services }); c.nat.masquerade = [...dizi(c.nat.masquerade).filter(x => x !== ad), ...(v.nat ? [ad] : [])]; }));
}
$("b-wan").addEventListener("click", () => arayuzPenceresi({}, true));
$("b-vlan").addEventListener("click", () => arayuzPenceresi({}, false));
$("b-bolge").addEventListener("click", () => bolgePenceresi("", {}));

/* ---- kullanıcılar */
const gizliVar = k => A.gizli[k] ? "Kayıtlı. Değiştirmek için yazın." : "Henüz girilmedi.";
const gizliYaz = async (ad, v) => { if (v) await api("gizli", { ad, deger: v }); };
const KAYIT = "Kaydedildi. Etkin olması için uygulayın.";
function cizKullanici() {
    const u = A.ayar.users || {}, d = u.directory || {}, w = u.warning || {}, ic = Object.entries(A.ayar.zones).filter(([, o]) => !(o || {}).external).map(([z]) => [z, z]);
    form("f-giris", [["enabled", "Kullanıcı girişini ve kullanıcı/grup kurallarını aç", "kutu", { deger: u.enabled }], ["login_zones", "İnternete çıkmak için giriş isteyen bölgeler", "coklu", { deger: dizi(u.login_zones), secenek: ic }],
        ["exempt", "Giriş istenmeyen adresler", "yazi", { deger: u.exempt, yardim: "Yazıcı, kamera gibi giriş yapamayan cihazlar." }], ["session_hours", "Oturum süresi (saat)", "sayi", { deger: u.session_hours || 9 }],
        ["agents", "Oturum bildiren etki alanı denetleyicileri", "yazi", { deger: u.agents, yardim: "Kullanıcı Windows'a girince otomatik tanınır. Kurulum: kılavuz." }], ["anahtar", "Bildirim anahtarı", "parola", { yardim: gizliVar("agent") + " En az 32 karakter." }]],
    "Kaydet", async v => { await gizliYaz("agent", v.anahtar); await degistir(c => { c.users = { ...c.users, enabled: v.enabled, login_zones: v.login_zones, exempt: ayir(v.exempt), session_hours: v.session_hours, agents: ayir(v.agents) }; }); return KAYIT; });
    form("f-dizin", [["type", "Tür", "secim", { deger: d.type || "ad", secenek: [["ad", "Active Directory"], ["ldap", "LDAP"]] }], ["servers", "Sunucular", "yazi", { deger: d.servers, ornek: "dc1.kurum.lan, dc2.kurum.lan", yardim: "Sertifikadaki adla aynı olmalı." }], ["base", "Arama kökü", "yazi", { deger: d.base, ornek: "DC=kurum,DC=lan" }],
        ["bind_user", "Okuma hesabı", "yazi", { deger: d.bind_user, ornek: "bozkurt@kurum.lan", yardim: "Yönetici olmayan sıradan bir hesap yeterlidir." }], ["parola", "Hesap parolası", "parola", { yardim: gizliVar("ldap") }], ["security", "Şifreleme", "secim", { deger: d.security || "ldaps", secenek: [["ldaps", "LDAPS (636)"], ["starttls", "STARTTLS (389)"]] }]],
    "Kaydet", async v => { await gizliYaz("ldap", v.parola); await degistir(c => { c.users = { ...c.users, directory: v.servers ? { type: v.type, servers: ayir(v.servers), base: v.base, bind_user: v.bind_user, security: v.security } : {} }; }); return KAYIT; });
    form("f-dizin-sina", [["ad", "Kullanıcı adı", "yazi", {}]], "Bağlantıyı sına", async v => { const s = await api("dizin_sina", v); return `Bulundu: ${s.dn}\nGruplar: ${s.gruplar.join(", ") || "yok"}`; });
    tablo("t-yerel", [["Kullanıcı"], ["Gruplar", "uzun"], [""]], Object.entries(A.yerel_kullanicilar).map(([k, g]) => [k, g.join(", ") || "-", { m: [dugme("Düzenle", () => yerelPenceresi(k, g)), dugme("Sil", e => is(e.target, async () => { await api("kullanici", { ad: k, sil: true }); await yukle(); }, `${k} silindi.`))] }]), "Yerel kullanıcı yok");
    form("f-uyari", [["blocked", "Yasak siteler", "metin", { deger: dizi((A.ayar.dns_filter || {}).blocked), satir: 6, yardim: "Her satıra bir alan adı. Alt alan adları da kapanır." }], ["ips", "IPS'te de engelle (başka DNS kullananlara karşı)", "kutu", { deger: dizi((A.ayar.ips || {}).block_domains).length > 0 }],
        ["enabled", "Yasak siteye girene uyarı sayfası göster", "kutu", { deger: w.enabled, yardim: "HTTPS sitelerde sayfanın görünmesi için Bozkurt uyarı sertifikası bilgisayarlara dağıtılmalıdır." }], ["title", "Uyarı başlığı", "yazi", { deger: w.title, ornek: "Yasak alana erişim denemesi" }],
        ["message", "Uyarı metni", "metin", { deger: w.message, satir: 4, ornek: "Boşsa hazır metin: erişim yasaktır, kayda alınmıştır, yinelenirse idari işlem yapılabilir." }], ["contact", "İletişim satırı", "yazi", { deger: w.contact }]],
    "Kaydet", async v => { await degistir(c => { const l = ayir(v.blocked.toLowerCase()); c.dns_filter.blocked = l; c.ips.block_domains = v.ips ? l : []; c.users = { ...c.users, warning: temiz({ title: v.title, message: v.message, contact: v.contact }) }; c.users.warning.enabled = v.enabled; }); return KAYIT; });
}
function yerelPenceresi(k, g) {
    pencere(k || "Yerel kullanıcı ekle", [...(k ? [] : [["ad", "Kullanıcı adı", "yazi", {}]]), ["parola", "Parola", "parola", { yardim: k ? "Boş bırakılırsa değişmez." : "En az 8 karakter." }], ["gruplar", "Gruplar", "yazi", { deger: g }]],
        async v => { await api("kullanici", { ad: k || v.ad, parola: v.parola, gruplar: ayir(v.gruplar) }); await yukle(); });
}
$("b-yerel").addEventListener("click", () => yerelPenceresi("", []));

/* ---- raporlar */
const ihlalSatir = x => [tarih(x.zaman), kisi(x.kullanici), x.ip, { m: x.hedef, s: "uzun" }, x.tur === "kural" ? { m: "Yasak ağa bağlantı", s: "kotu" } : x.sayfa ? { m: "Sayfayı açtı", s: "kotu" } : { m: "Alan adı sorgusu", s: "soluk" }, sayi(x.adet), x.onay ? "Okudum dedi" : x.sayfa ? "Uyarı gösterildi" : "-"];
const IHLAL_B = [["Zaman"], ["Kullanıcı"], ["Adres"], ["Hedef", "uzun"], ["Tür"], ["Sayı", "sayi"], ["Uyarı"]];
const kisi = k => k.startsWith("(") ? k : { m: dugme(k, () => raporla(k)) };
let raporGun = 7;
async function raporla(kullanici) {
    const r = await api("rapor", { gun: raporGun, kullanici });
    $("rapor-genel").hidden = !!kullanici; $("rapor-kisi").hidden = !kullanici;
    $("rapor-not").textContent = !r.acik ? "Site istatistiği kapalı. Açmadan önce çalışanları kişisel verilerin işlenmesi hakkında bilgilendirin (KVKK aydınlatma metni)." : !r.ips ? "Site istatistiği için IPS açık olmalı." : "Yalnız site adı kaydedilir; sayfa adresi ve içerik kaydedilmez. Kişi raporunu açmanız kayda geçer.";
    const g = Math.max(1, ...(r.gunler || []).map(x => x.adet));
    if (kullanici) {
        $("rk-ad").textContent = `${kullanici}, son ${raporGun} gün`;
        tablo("t-ks", [["Site"], ["Bağlantı", "sayi"], ["Gün", "sayi"], ["İlk"], ["Son"]], r.siteler.map(x => [x.alan, sayi(x.adet), x.gun, tarih(x.ilk), tarih(x.son)]));
        tablo("t-ki", IHLAL_B, r.ihlaller.map(x => { const s = ihlalSatir(x); s[1] = x.kullanici; return s; }), "İhlal yok");
        tablo("t-ko", [["Adres"], ["Kaynak"], ["Başlangıç"], ["Bitiş"]], r.oturumlar.map(x => [x.ip, x.kaynak, tarih(x.bas), x.bit ? tarih(x.bit) : "açık"]));
        return;
    }
    $("grafik").replaceChildren(...(r.gunler.length ? r.gunler.map(x => { const d = el("div"), i = el("i"); i.style.height = Math.round(80 * x.adet / g) + "%"; d.title = `${x.gun}: ${sayi(x.adet)} bağlantı, ${x.kullanici} kullanıcı`; d.append(el("span", sayi(x.adet)), i, el("span", x.gun.slice(8) + "." + x.gun.slice(5, 7))); return d; }) : [el("span", "Kayıt yok", "soluk")]));
    tablo("t-rk", [["Kullanıcı"], ["Bağlantı", "sayi"], ["Farklı site", "sayi"], ["İhlal", "sayi"], ["Son görülme"]], r.kullanicilar.map(x => [kisi(x.kullanici), sayi(x.adet), sayi(x.site), x.ihlal ? { m: x.ihlal, s: "sayi kotu" } : 0, tarih(x.son)]));
    tablo("t-rs", [["Site"], ["Bağlantı", "sayi"], ["Kullanıcı", "sayi"]], r.siteler.slice(0, 50).map(x => [x.alan, sayi(x.adet), sayi(x.kullanici)]));
    tablo("t-ri", IHLAL_B, r.ihlaller.map(ihlalSatir), "İhlal yok");
}
$("b-rapor-geri").addEventListener("click", () => raporla());
function cizRapor() {
    const m = ((A.ayar.users || {}).monitoring) || {};
    form("f-rapor", [["gun", "Dönem", "secim", { deger: String(raporGun), secenek: [["1", "Bugün"], ["7", "7 gün"], ["30", "30 gün"], ["90", "90 gün"]], degisince: v => { raporGun = Number(v); raporla().catch(e => ileti(e.message, true)); } }], ["enabled", "Site istatistiği tut", "kutu", { deger: m.enabled }], ["retention_days", "Saklama (gün)", "sayi", { deger: m.retention_days || 90 }]],
        "Ayarı kaydet", async v => { await degistir(c => { c.users = { ...c.users, monitoring: { enabled: v.enabled, retention_days: v.retention_days } }; }); return KAYIT; });
}

/* ---- bildirimler */
let sonBildirim = null;
function cizBildirimAyar() {
    const a = A.ayar.alerts || {}, m = a.email || {}, s = a.sms || {}, v0 = a.events || {}, V = { ihlal: ["panel", "email"], saldiri: ["panel", "email"], hat: ["panel", "email", "sms"], servis: ["panel", "email", "sms"], giris: ["panel", "email"], ayar: ["panel"], damga: ["panel", "email"], kaynak: ["panel", "email", "sms"] };
    const sina = k => dugme("Sınama gönder", e => is(e.target, () => api("bildirim_sina", { kanal: k }), "Sınama iletisi gönderildi.")); const ek = k => { const b = sina(k); b.className = "ikincil"; return [b]; };
    form("f-eposta", [["server", "Sunucu", "yazi", { deger: m.server, ornek: "posta.kurum.lan" }], ["port", "Port", "sayi", { deger: m.port || 587 }], ["security", "Şifreleme", "secim", { deger: m.security || "starttls", secenek: [["starttls", "STARTTLS (587)"], ["ssl", "SSL (465)"], ["none", "Yok (kurum içi, parolasız)"]] }], ["username", "Kullanıcı adı", "yazi", { deger: m.username }], ["parola", "Parola", "parola", { yardim: gizliVar("smtp") }],
        ["from", "Gönderen", "yazi", { deger: m.from, ornek: "bozkurt@kurum.lan" }], ["to", "Alıcılar", "yazi", { deger: m.to, yardim: "Virgülle ayırın." }]],
    "Kaydet", async v => { await gizliYaz("smtp", v.parola); await degistir(c => { const { parola, ...y } = v; c.alerts = { ...c.alerts, email: v.server ? temiz({ ...y, to: ayir(v.to) }) : {} }; }); return KAYIT; }, ek("email"));
    form("f-sms", [["provider", "Sağlayıcı", "secim", { deger: s.provider || "netgsm", secenek: [["netgsm", "NetGSM"], ["http", "Diğer (HTTPS adresi)"]] }], ["username", "Kullanıcı kodu", "yazi", { deger: s.username, yardim: "NetGSM için." }], ["header", "Mesaj başlığı", "yazi", { deger: s.header, yardim: "NetGSM'de onaylı başlık." }], ["parola", "Parola", "parola", { yardim: gizliVar("sms") }],
        ["url", "Adres", "yazi", { deger: s.url, ornek: "https://sms.example/gonder?no={telefon}&mesaj={mesaj}&anahtar={sifre}", yardim: "Yalnız diğer sağlayıcılar için." }], ["to", "Telefonlar", "yazi", { deger: s.to, ornek: "5321234567" }]],
    "Kaydet", async v => { await gizliYaz("sms", v.parola); await degistir(c => { const y = v.provider === "netgsm" ? { provider: v.provider, username: v.username, header: v.header } : { provider: v.provider, url: v.url }; c.alerts = { ...c.alerts, sms: v.to ? { ...y, to: ayir(v.to) } : {} }; }); return KAYIT; }, ek("sms"));
    form("f-olay", [...Object.entries(A.olaylar).map(([k, t]) => [k, t, "coklu", { deger: k in v0 ? dizi(v0[k]) : V[k], secenek: [["panel", "Panel"], ["email", "E-posta"], ["sms", "SMS"]] }]), ["cooldown_minutes", "Aynı uyarıyı yineleme süresi (dakika)", "sayi", { deger: a.cooldown_minutes || 30 }]],
        "Kaydet", async v => { await degistir(c => { const { cooldown_minutes, ...e } = v; c.alerts = { ...c.alerts, events: e, cooldown_minutes }; }); return KAYIT; });
}
async function bildirimYenile(okundu) {
    const b = await api("bildirimler", okundu ? { okundu } : {}), yeni = b.liste.filter(x => !x.okundu);
    $("sayi").hidden = !b.okunmamis; $("sayi").textContent = b.okunmamis;
    document.title = (b.okunmamis ? `(${b.okunmamis}) ` : "") + "Bozkurt";
    const kritik = yeni.find(x => x.onem === "kritik");
    $("alarm").hidden = !kritik;
    if (kritik) { $("alarm-b").textContent = kritik.baslik; $("alarm-m").textContent = `${tarih(kritik.zaman)}\n${kritik.metin.slice(0, 300)}`; $("b-alarm").onclick = () => bildirimYenile(kritik.id); }
    if (sonBildirim !== null && "Notification" in window && Notification.permission === "granted") yeni.filter(x => x.id > sonBildirim).slice(0, 3).forEach(x => new Notification("Bozkurt: " + x.baslik, { body: x.metin.slice(0, 200) }));
    sonBildirim = b.liste.length ? b.liste[0].id : 0;
    const kanal = v => v ? { m: v, s: v === "gönderildi" ? "iyi" : v.startsWith("HATA") ? "kotu uzun" : "soluk" } : "-";
    tablo("t-bil", [["Zaman"], ["Önem"], ["Olay", "uzun"], ["Ayrıntı", "uzun"], ["E-posta"], ["SMS"]], b.liste.map(x => [tarih(x.zaman), { m: { kritik: "Kritik", uyari: "Uyarı", bilgi: "Bilgi" }[x.onem], s: { kritik: "kotu", uyari: "uy", bilgi: "soluk" }[x.onem] }, x.okundu ? x.baslik : { m: el("b", x.baslik) }, x.metin, kanal(x.eposta), kanal(x.sms)]), "Bildirim yok");
}
$("b-okundu").addEventListener("click", () => bildirimYenile(sonBildirim));
$("b-izin").addEventListener("click", async () => ileti("Notification" in window && await Notification.requestPermission() === "granted" ? "Masaüstü bildirimi açıldı. Bu sayfa açık kaldıkça çalışır." : "Tarayıcı masaüstü bildirimine izin vermedi.", !("Notification" in window)));

/* ---- durum */
let D = null;
function ciz(d) {
    D = d;
    $("ad").textContent = d.ad;
    const g = Math.floor(d.calisma / 86400), s = Math.floor(d.calisma % 86400 / 3600), dk = Math.floor(d.calisma % 3600 / 60);
    $("alt").textContent = `Bozkurt ${d.surum}, ${g ? g + " gün " : ""}${s} saat ${dk} dk çalışıyor`;
    $("onay").hidden = !d.onay_bekliyor; $("adayvar").hidden = !d.aday_var || d.onay_bekliyor;
    $("kutular").replaceChildren(...[
        [sayi(d.oturum), `bağlantı (üst sınır ${sayi(d.oturum_ust)})`], [sayi(d.kullanici), "tanınan kullanıcı"],
        [d.yuk.toLocaleString("tr-TR", { maximumFractionDigits: 2 }), `işlemci yükü (${d.cekirdek} çekirdek)`], ["%" + d.bellek, "bellek kullanımı"], [sayi(d.koruma["ortuk-ret"] || 0), "kuralsız trafik reddi"]
    ].map(([a, b]) => { const k = el("div", undefined, "kutu"); k.append(el("b", a), el("span", b)); return k; }));
    tablo("t-ara", [["Ad"], ["Aygıt"], ["Bölge"], ["Adres"], ["Durum"], ["Gelen", "sayi"], ["Giden", "sayi"]],
        d.arayuzler.map(i => [i.ad, i.aygit, i.bolge, i.adres, { m: i.durum === "up" ? "Bağlı" : "Bağlı değil", s: i.durum === "up" ? "iyi" : "kotu" }, bayt(i.rx), bayt(i.tx)]));
    $("servisler").replaceChildren(...d.servisler.map(x => { const e = el("span", x.ad + ": "); const k = { active: ["çalışıyor", "iyi"], failed: ["HATA", "kotu"] }[x.durum] || ["kapalı", "soluk"]; e.append(el("b", k[0], k[1])); return e; }));
    const z = d.damga;
    $("d-durum").textContent = (z.acik ? `Açık (${z.saglayici === "kamusm" ? "Kamu SM" : "RFC 3161"})` : "Kapalı. Açmak için Metin bölümünde logging.timestamp") +
        `\nSon damga: ${z.son ? tarih(z.son) : "yok"}, toplam ${sayi(z.adet)}` + (z.bakiye != null ? `, kalan kontör ${sayi(z.bakiye)}` : "") +
        (z.acik && z.bekliyor ? "\nDamga bekleyen kayıt var" : "") + (z.acik && !z.kok ? "\nKök sertifika tanımlı değil" : "") + (z.hata ? `\nSon hata: ${z.hata}` : "");
    $("d-durum").className = z.hata ? "kotu" : z.acik ? "" : "soluk"; $("b-damgala").disabled = !z.acik;
    tablo("t-kor", [["Koruma"], ["Düşürülen paket", "sayi"]], Object.entries(d.koruma).map(([a, b]) => [a, sayi(b)]), "Sayaç yok");
    tablo("t-ips", [["Zaman"], ["Kaynak"], ["Hedef"], ["İşlem"], ["İmza", "uzun"]],
        d.alarmlar.map(a => [a.zaman.replace("T", " "), a.kaynak, a.hedef, { m: a.islem === "blocked" ? "Düşürüldü" : "Uyarı", s: a.islem === "blocked" ? "kotu" : "soluk" }, a.imza]), "Alarm yok");
    tablo("t-otu", [["Kullanıcı"], ["Adres"], ["Kaynak"], ["Başlangıç"], ["Bitiş"], ["Gruplar", "uzun"], [""]], d.oturumlar.map(o => [o.kullanici, o.ip, { portal: "Giriş sayfası", "etki-alani": "Windows oturumu", vpn: "VPN" }[o.kaynak] || o.kaynak, tarih(o.bas), tarih(o.bit), o.gruplar.join(", "), { m: [dugme("Oturumu kapat", e => is(e.target, () => api("oturum_kapat", { ip: o.ip }), `${o.kullanici} oturumu kapatıldı.`))] }]), "Açık oturum yok");
}
function cizAyar() { cizKurallar(); cizAg(); cizKullanici(); cizRapor(); cizBildirimAyar(); $("metin").value = ""; if (!$("ayar").hidden) metniAl(); }
const yenile = () => calistir(["status", "--json"]).then(x => ciz(JSON.parse(x))).then(() => bildirimYenile()).catch(e => ileti("Durum okunamadı: " + (e.message || e) + "\nÜstteki 'Yönetici erişimi' düğmesini açın.", true));
const metniAl = () => calistir(["candidate-get"]).then(x => { $("metin").value = x; }).catch(e => ileti(e.message, true));
document.querySelectorAll("nav button").forEach(b => b.addEventListener("click", () => {
    document.querySelectorAll("nav button").forEach(x => x.classList.toggle("secili", x === b));
    document.querySelectorAll("main>section").forEach(s => { s.hidden = s.id !== b.dataset.s; });
    if (b.dataset.s === "ayar" && !$("metin").value) metniAl();
    if (b.dataset.s === "raporlar") raporla().catch(e => ileti(e.message, true));
    if (b.dataset.s === "ag") cizAg();
}));
$("b-kaydet").addEventListener("click", e => is(e.target, async () => { await calistir(["candidate-set"], $("metin").value); await yukle(); }, "Denetimden geçti ve kaydedildi. Henüz uygulanmadı."));
$("b-uygula").addEventListener("click", e => is(e.target, async () => { await calistir(["commit", "confirm", "5"]); await yukle(); }, "Uygulandı. 5 dakika içinde onaylayın."));
$("b-fark").addEventListener("click", () => { pencere("Uygulanacak değişiklikler", null, null); const p = el("pre", A.fark || "Fark yok"); $("p-icerik").replaceChildren(p); });
$("b-at").addEventListener("click", e => is(e.target, async () => { await calistir(["discard"]); await yukle(); }, "Değişiklikler atıldı."));
$("b-onayla").addEventListener("click", e => is(e.target, () => calistir(["confirm"]), "Onaylandı."));
$("b-geri").addEventListener("click", e => is(e.target, async () => { await calistir(["rollback"]); await yukle(); }, "Geri alındı."));
$("b-damgala").addEventListener("click", e => is(e.target, () => calistir(["timestamp", "now"])));
$("b-dogrula").addEventListener("click", e => is(e.target, () => calistir(["timestamp", "verify"])));
yukle().then(() => form("f-sina", [["bolge", "Nereden", "secim", { deger: "personel", secenek: bolgeler() }], ["proto", "Protokol", "secim", { secenek: [["tcp", "TCP"], ["udp", "UDP"], ["icmp", "Ping"]] }], ["kaynak", "Kaynak IP", "yazi", { ornek: "10.10.0.50" }], ["hedef", "Hedef IP", "yazi", { ornek: "8.8.8.8" }], ["port", "Port", "sayi", { deger: 443 }], ["kullanici", "Kullanıcı", "yazi", { ornek: "isteğe bağlı" }]],
    "Sına", async v => { const s = await api("sina", v); $("sina-sonuc").hidden = false; $("sina-sonuc").textContent = s.adimlar.join("\n") + `\nSONUÇ: ${s.karar === "permit" ? "İZİN" : "RET"}`; })).catch(e => ileti(e.message, true)).then(yenile);
setInterval(yenile, 10000);
