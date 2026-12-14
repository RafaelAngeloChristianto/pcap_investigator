
import argparse
from scapy.all import rdpcap
import os
from analyzer import extract_ip_addresses

parser = argparse.ArgumentParser(
    description="PCAP Investigator Tool with Scapy"
)

parser.add_argument(
    "pcap",
    help="Path to the PCAP file to analyze"
)

args = parser.parse_args()

if not os.path.isfile(args.pcap):
    parser.error(f"PCAP file does not exist: {args.pcap}")

print("Loading PCAP file:", args.pcap)

packets = rdpcap(args.pcap)

print(f"Total packets loaded: {len(packets)}")

if __name__ == "__main__":
    ip_addresses, packet_counter = extract_ip_addresses(args.pcap)

    print(f"There are {len(ip_addresses)} unique IP addresses found:")

    for i, ip in enumerate(ip_addresses):
        print(f"{i+1}: {ip} - {packet_counter[ip]} occurrences")
