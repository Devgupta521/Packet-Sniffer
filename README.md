# RD CYBERFORGE – Packet Sniffer & Network Tracer

A basic cross-platform desktop packet capture and network tracing tool for authorized troubleshooting, education, and lab use.

## Features
- Live packet capture from a selected network interface
- BPF capture filter field (examples: `tcp`, `udp port 53`, `host 192.168.1.10`)
- IPv4/IPv6, TCP, UDP, ICMP, ARP and DNS identification
- Packet list with source, destination, protocol, ports, length and summary
- Packet inspector with metadata and a bounded 512-byte hex/ASCII preview
- UDP traceroute
- Export captured packets to CSV or PCAP

## Project structure
```text
rd_cyberforge_packet_sniffer/
├── main.py
├── requirements.txt
├── README.md
└── packet_tracer/
    ├── __init__.py
    ├── capture.py
    ├── exporter.py
    ├── tracer.py
    └── ui.py
```

## Requirements
- Python 3.11 or newer recommended
- Windows: install the Npcap driver from https://npcap.com/ (enable WinPcap API-compatible mode if offered). Run the app in an elevated terminal for packet capture.
- Linux: install libpcap and run capture with the required privileges. On Debian/Ubuntu:
  `sudo apt update && sudo apt install -y libpcap-dev`
- Install Python dependencies:
  `python -m pip install -r requirements.txt`

## Run
From this project directory:
```bash
python main.py
```

Windows (PowerShell, Administrator):
```powershell
py -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

Linux:
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
sudo .venv/bin/python main.py
```

## Usage
1. Select the interface connected to the network you are authorized to inspect.
2. Optionally enter a BPF capture filter, such as `tcp port 443`.
3. Click **Start capture**. Select a row to inspect its packet metadata and hex preview.
4. Stop capture before exporting if you want a fixed snapshot.
5. Use **Export CSV** or **Export PCAP**.
6. Open the Network tracer tab and enter a destination you are permitted to test.

## Important limitations
- Capture visibility depends on the selected interface, operating system, driver, permissions, and network topology. On switched networks, this generally captures traffic visible to that host, not every packet on the LAN.
- This initial version does not decrypt TLS, reconstruct application sessions, or perform intrusion detection.
- Some routers suppress traceroute replies, so blank/missing hops are expected.
- The packet inspector shows a short raw hex preview; it does not attempt to decode or display application secrets.
- Use only on networks and devices you own or have explicit permission to monitor. Avoid capturing sensitive third-party traffic.

## Packaging
For a Windows executable, install PyInstaller and run:
```bash
python -m pip install pyinstaller
pyinstaller --noconfirm --windowed --name RDCyberForgePacketTracer main.py
```
For Linux, build on Linux:
```bash
python -m pip install pyinstaller
pyinstaller --noconfirm --name rdcyberforge-packet-tracer main.py
```
Build separately on each target OS; a Windows executable is not a Linux executable and vice versa.
