"use strict";
/* Kayıtlardan gelen metinleri saldırgan belirleyebilir: yalnız textContent kullanılır. */
const $ = id => document.getElementById(id);
const calistir = (a, giris) => {
    const p = cockpit.spawn(["/usr/local/sbin/bozkurt", ...a], { superuser: "require", err: "message" });
    if (giris !== undefined) p.input(giris);
    return p;
};
const sayi = n => Number(n).toLocaleString("tr-TR");
const bayt = n => { const b = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return n.toLocaleString("tr-TR", { maximumFractionDigits: 1 }) + " " + b[i]; };
const el = (ad, metin, sinif) => { const e = document.createElement(ad); if (metin !== undefined) e.textContent = metin; if (sinif) e.className = sinif; return e; };
function tablo(id, basliklar, satirlar, bos) {
    const t = $(id), r = el("tr");
    basliklar.forEach(b => r.append(el("th", b[0], b[1])));
    const s = satirlar.map(x => { const tr = el("tr"); x.forEach((h, i) => tr.append(el("td", h && h.m !== undefined ? h.m : h, (h && h.s) || basliklar[i][1]))); return tr; });
    if (!s.length) { const tr = el("tr"), td = el("td", bos, "soluk"); td.colSpan = basliklar.length; tr.append(td); s.push(tr); }
    t.replaceChildren(r, ...s);
}
function ciz(d) {
    $("ad").textContent = d.ad;
    const g = Math.floor(d.calisma / 86400), s = Math.floor(d.calisma % 86400 / 3600), dk = Math.floor(d.calisma % 3600 / 60);
    $("alt").textContent = `Bozkurt ${d.surum}, ${g ? g + " gün " : ""}${s} saat ${dk} dk çalışıyor`;
    $("onay").hidden = !d.onay_bekliyor;
    $("kutular").replaceChildren(...[
        [sayi(d.oturum), `oturum (üst sınır ${sayi(d.oturum_ust)})`],
        [d.yuk.toLocaleString("tr-TR", { maximumFractionDigits: 2 }), `işlemci yükü (${d.cekirdek} çekirdek)`],
        ["%" + d.bellek, "bellek kullanımı"], [sayi(d.koruma["ortuk-ret"] || 0), "kuralsız trafik reddi"]
    ].map(([a, b]) => { const k = el("div", undefined, "kutu"); k.append(el("b", a), el("span", b)); return k; }));
    tablo("t-ara", [["Ad"], ["Aygıt"], ["Bölge"], ["Adres"], ["Durum"], ["Gelen", "sayi"], ["Giden", "sayi"]],
        d.arayuzler.map(i => [i.ad, i.aygit, i.bolge, i.adres, { m: i.durum === "up" ? "Bağlı" : "Bağlı değil", s: i.durum === "up" ? "iyi" : "kotu" }, bayt(i.rx), bayt(i.tx)]));
    $("servisler").replaceChildren(...d.servisler.map(x => { const e = el("span", x.ad + ": "); const k = { active: ["çalışıyor", "iyi"], failed: ["HATA", "kotu"] }[x.durum] || ["kapalı", "soluk"]; e.append(el("b", k[0], k[1])); return e; }));
    const z = d.damga, tarih = s => new Date(s * 1000).toLocaleString("tr-TR");
    $("d-durum").textContent = (z.acik ? `Açık (${z.saglayici === "kamusm" ? "Kamu SM" : "RFC 3161"})` : "Kapalı. Açmak için Ayarlar bölümünde logging.timestamp") +
        `\nSon damga: ${z.son ? tarih(z.son) : "yok"}, toplam ${sayi(z.adet)}` + (z.bakiye != null ? `, kalan kontör ${sayi(z.bakiye)}` : "") +
        (z.acik && z.bekliyor ? "\nDamga bekleyen kayıt var" : "") + (z.acik && !z.kok ? "\nKök sertifika tanımlı değil" : "") + (z.hata ? `\nSon hata: ${z.hata}` : "");
    $("d-durum").className = z.hata ? "kotu" : z.acik ? "" : "soluk";
    $("b-damgala").disabled = !z.acik;
    tablo("t-kor", [["Koruma"], ["Düşürülen paket", "sayi"]], Object.entries(d.koruma).map(([a, b]) => [a, sayi(b)]), "Sayaç yok");
    tablo("t-kur", [["No"], ["Ad", "uzun"], ["İşlem"], ["İsabet", "sayi"]],
        d.kurallar.map(r => [r.id, r.ad + (r.kapali ? " (kapalı)" : ""), { m: { permit: "İzin", deny: "Engelle", reject: "Reddet" }[r.islem], s: r.islem === "permit" ? "iyi" : "kotu" }, sayi(r.paket)]));
    tablo("t-ips", [["Zaman"], ["Kaynak"], ["Hedef"], ["İşlem"], ["İmza", "uzun"]],
        d.alarmlar.map(a => [a.zaman.replace("T", " "), a.kaynak, a.hedef, { m: a.islem === "blocked" ? "Düşürüldü" : "Uyarı", s: a.islem === "blocked" ? "kotu" : "soluk" }, a.imza]), "Alarm yok");
}
const ileti = (m, kotu) => { $("ileti").textContent = m; $("ileti").className = kotu ? "kotu" : "iyi"; };
const yenile = () => calistir(["status", "--json"]).then(x => ciz(JSON.parse(x))).catch(e => ileti("Durum okunamadı: " + (e.message || e) + "\nÜstteki 'Yönetici erişimi' düğmesini açın.", true));
const metniAl = () => calistir(["candidate-get"]).then(x => { $("metin").value = x; }).catch(e => ileti(e.message, true));
async function is(dugme, f, tamam) {
    dugme.disabled = true;
    try { const c = await f(); ileti(tamam || c); } catch (e) { ileti(e.message || String(e), true); }
    dugme.disabled = false; yenile();
}
document.querySelectorAll("nav button").forEach(b => b.addEventListener("click", () => {
    document.querySelectorAll("nav button").forEach(x => x.classList.toggle("secili", x === b));
    document.querySelectorAll("main>section").forEach(s => { s.hidden = s.id !== b.dataset.s; });
    if (b.dataset.s === "ayar" && !$("metin").value) metniAl();
}));
$("b-kaydet").addEventListener("click", e => is(e.target, () => calistir(["candidate-set"], $("metin").value), "Denetimden geçti ve aday olarak kaydedildi. Henüz uygulanmadı."));
$("b-uygula").addEventListener("click", e => is(e.target, async () => { await calistir(["candidate-set"], $("metin").value); await calistir(["commit", "confirm", "5"]); }, "Uygulandı. 5 dakika içinde onaylayın."));
$("b-at").addEventListener("click", e => is(e.target, async () => { await calistir(["discard"]); await metniAl(); }, "Değişiklikler atıldı."));
$("b-onayla").addEventListener("click", e => is(e.target, () => calistir(["confirm"]), "Onaylandı."));
$("b-geri").addEventListener("click", e => is(e.target, async () => { await calistir(["rollback"]); await metniAl(); }, "Geri alındı."));
$("b-damgala").addEventListener("click", e => is(e.target, () => calistir(["timestamp", "now"])));
$("b-dogrula").addEventListener("click", e => is(e.target, () => calistir(["timestamp", "verify"])));
yenile(); setInterval(yenile, 10000);
