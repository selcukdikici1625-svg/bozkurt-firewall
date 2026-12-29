#!/bin/sh
# keepalived çağırır: oturum tablosunu eşle, DHCP'yi yalnız etkin düğümde çalıştır
C="conntrackd -C /etc/conntrackd/conntrackd.conf"
echo "$1" > /run/bozkurt-ha
logger -t bozkurt "yedeklilik durumu: $1"
case "$1" in
  master) $C -c; $C -f; $C -R; $C -B; systemctl --no-block restart kea-dhcp4-server ;;
  backup) $C -t; $C -n; systemctl --no-block stop kea-dhcp4-server ;;
  fault)  $C -t; systemctl --no-block stop kea-dhcp4-server ;;
esac
exit 0
