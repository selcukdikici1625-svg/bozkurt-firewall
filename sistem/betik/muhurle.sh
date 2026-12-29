#!/bin/bash
# Döndürülmüş kayıtların SHA-256 özetini zincirler: eski bir dosya değişirse zincir tutmaz.
# Zaman damgasını ardından 'bozkurt damga-dene' alır (src/bozkurt/damga.py).
set -euo pipefail
D=/var/log/bozkurt; Z="$D/muhur.zincir"
cd "$D"
if [ "${1:-}" = "--dogrula" ]; then
  onceki=0; hata=0
  while read -r halka ozet ad; do
    [ "$(printf '%s %s %s' "$onceki" "$ozet" "$ad" | sha256sum | cut -d' ' -f1)" = "$halka" ] || { echo "ZİNCİR BOZUK: $ad"; hata=1; }
    if [ -f "$ad" ]; then [ "$(sha256sum < "$ad" | cut -d' ' -f1)" = "$ozet" ] || { echo "DEĞİŞMİŞ: $ad"; hata=1; }; else echo "yok (saklama süresi dolmuş olabilir): $ad"; fi
    onceki=$halka
  done < "$Z"
  [ $hata = 0 ] && echo "Zincir sağlam."
  exit $hata
fi
touch "$Z"; chmod 0640 "$Z"
for f in $(find . -maxdepth 1 -name '*.log-*.gz' -printf '%f\n' | sort -t- -k2); do
  grep -q " $f\$" "$Z" && continue
  onceki=$(tail -n1 "$Z" | cut -d' ' -f1); onceki=${onceki:-0}
  ozet=$(sha256sum < "$f" | cut -d' ' -f1)
  halka=$(printf '%s %s %s' "$onceki" "$ozet" "$f" | sha256sum | cut -d' ' -f1)
  echo "$halka $ozet $f" >> "$Z"
done
