import csv
from scapy.all import Ether, wrpcap

def export_csv(path, records):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Time", "Source", "Destination", "Protocol", "Length",
                         "Source Port", "Destination Port", "Info"])
        for p in records:
            writer.writerow([p["time"], p["src"], p["dst"], p["protocol"],
                             p["length"], p["src_port"], p["dst_port"], p["info"]])

def export_pcap(path, records):
    packets = []
    for item in records:
        try:
            packets.append(Ether(item["raw"]))
        except Exception:
            continue
    if not packets:
        raise ValueError("There are no exportable packets in this capture.")
    wrpcap(path, packets)
