#!/bin/bash
# =============================================
# ANTARES USB TETHERING HOTSPOT
# Internet: Phone via USB cable
# Hotspot: Built-in WiFi (wlan0)
# =============================================

echo "========================================="
echo "  ANTARES USB TETHERING SETUP"
echo "========================================="
echo ""
echo "1. Plug phone into Pi via USB cable"
echo "2. Enable USB Tethering on phone"
echo "   Android: Settings > Hotspot > USB Tethering ON"
echo "   iPhone: Settings > Personal Hotspot ON"
echo ""
echo "Waiting for USB connection..."
echo ""

# Install needed packages
sudo apt install -y hostapd dnsmasq 2>/dev/null

# Stop any running services
sudo systemctl stop hostapd 2>/dev/null
sudo systemctl stop dnsmasq 2>/dev/null
sudo pkill hostapd 2>/dev/null
sudo pkill dnsmasq 2>/dev/null

# Clear old firewall rules
sudo iptables -F
sudo iptables -t nat -F
sudo iptables -F FORWARD

# =============================================
# CONFIGURE DNSMASQ (DHCP Server)
# =============================================
sudo tee /etc/dnsmasq.conf > /dev/null << 'DNS'
interface=wlan0
dhcp-range=192.168.10.10,192.168.10.100,255.255.255.0,24h
domain=antares
address=/antares.local/192.168.10.1
DNS

# =============================================
# CONFIGURE HOSTAPD (WiFi Access Point)
# =============================================
sudo tee /etc/hostapd/hostapd.conf > /dev/null << 'HOST'
interface=wlan0
driver=nl80211
ssid=ANTARES-Secure
hw_mode=g
channel=7
wmm_enabled=0
macaddr_acl=0
auth_algs=1
ignore_broadcast_ssid=0
wpa=2
wpa_passphrase=admin123
wpa_key_mgmt=WPA-PSK
wpa_pairwise=TKIP
rsn_pairwise=CCMP
HOST

# =============================================
# START HOTSPOT
# =============================================
sudo systemctl unmask hostapd 2>/dev/null
sudo systemctl start hostapd
sudo systemctl start dnsmasq

# Give wlan0 a static IP
sudo ip link set wlan0 down 2>/dev/null
sudo ip addr flush dev wlan0 2>/dev/null
sudo ip addr add 192.168.10.1/24 dev wlan0
sudo ip link set wlan0 up

# Enable IP forwarding (router mode)
sudo sysctl -w net.ipv4.ip_forward=1 > /dev/null

# =============================================
# DETECT USB TETHERING
# =============================================
echo "Detecting phone USB tethering..."
USB_FOUND=""
sleep 5

# Try all possible USB interface names
for iface in usb0 eth1 enp0s20u1 enp0s20f0u1 enx*; do
    # Expand wildcard
    for actual in $iface; do
        if ip link show "$actual" > /dev/null 2>&1; then
            if [ "$actual" != "eth0" ]; then
                USB_FOUND="$actual"
                break 2
            fi
        fi
    done
done

# Also check with ifconfig
if [ -z "$USB_FOUND" ]; then
    USB_FOUND=$(ifconfig 2>/dev/null | grep -o '^[a-z0-9]*' | grep -v '^lo$\|^wlan\|^eth0$\|^docker' | head -1)
fi

if [ -n "$USB_FOUND" ]; then
    echo "USB tethering detected on: $USB_FOUND"
    
    # Get IP from phone
    sudo dhclient $USB_FOUND 2>/dev/null &
    sleep 3
    
    # NAT via USB
    sudo iptables -t nat -A POSTROUTING -o $USB_FOUND -j MASQUERADE
    sudo iptables -A FORWARD -i wlan0 -o $USB_FOUND -j ACCEPT
    sudo iptables -A FORWARD -i $USB_FOUND -o wlan0 -m state --state RELATED,ESTABLISHED -j ACCEPT
    
    echo ""
    echo "========================================="
    echo "  ✅ HOTSPOT READY"
    echo "========================================="
    echo "  WiFi: ANTARES-Secure"
    echo "  Password: admin123"
    echo "  Pi IP: 192.168.10.1"
    echo "  Internet: Phone USB ($USB_FOUND)"
    echo "========================================="
else
    echo ""
    echo "========================================="
    echo "  ⚠️  USB TETHERING NOT DETECTED"
    echo "========================================="
    echo "  Make sure:"
    echo "  1. Phone is plugged into Pi USB port"
    echo "  2. USB Tethering is ON in phone settings"
    echo "  3. Phone is unlocked"
    echo "========================================="
    echo ""
    echo "Available interfaces:"
    ip link show | grep -E "^[0-9]+:" | awk '{print $2}'
fi
