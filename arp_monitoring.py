import scapy.all as scapy

def get_mac(ip):
    """Send an ARP request to get the real MAC address of an IP."""
    arp_request = scapy.ARP(pdst=ip)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast / arp_request
    answered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)[0]
    if answered_list:
        return answered_list[0][1].hwsrc
    else:
        return None

def sniff(packet):
    """Check ARP replies for inconsistencies (possible spoofing)."""
    if packet.haslayer(scapy.ARP) and packet[scapy.ARP].op == 2:  # ARP reply
        try:
            real_mac = get_mac(packet[scapy.ARP].psrc)   # Ask the network directly
            response_mac = packet[scapy.ARP].hwsrc       # MAC in the ARP reply
            if real_mac and real_mac != response_mac:
                print(f"[!] ALERT: Possible ARP spoofing detected!")
                print(f"IP: {packet[scapy.ARP].psrc}")
                print(f"Real MAC: {real_mac}, Fake MAC: {response_mac}")
        except IndexError:
            pass

print(" Starting ARP monitoring... Press Ctrl+C to stop.")
scapy.sniff(iface="eth0", store=False, prn=sniff)

