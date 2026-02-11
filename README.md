# ARP-MONITORING
- The script starts sniffing packets on your Kali VM’s network interface. -
-  It listens specifically for ARP replies. -
-  For each ARP reply, it double‑checks the MAC address by sending its own ARP request.
-  If the MAC in the reply doesn’t match the “real” MAC, it prints an alert.
