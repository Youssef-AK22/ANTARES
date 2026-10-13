#!/bin/bash
case "$1" in
  start) sudo systemctl start hostapd dnsmasq && echo "✅ Hotspot ON" ;;
  stop) sudo systemctl stop hostapd dnsmasq && echo "✅ Hotspot OFF" ;;
  *) echo "Usage: ./hotspot.sh start|stop" ;;
esac
