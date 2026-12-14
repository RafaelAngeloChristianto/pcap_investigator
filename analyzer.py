
from scapy.all import PcapReader, IP, IPv6

def extract_ip_addresses(pcap_file):
    # defining the variables
    unique_ips = set()
    packet_counter = {}

    with PcapReader(pcap_file) as packets:
        for packet in packets:
            if IP in packet:
                unique_ips.add(packet[IP].src)
                unique_ips.add(packet[IP].dst)

                for ip in [packet[IP].src, packet[IP].dst]:
                    if ip in packet_counter:
                        packet_counter[ip] += 1
                    else:
                        packet_counter[ip] = 1

            elif IPv6 in packet:
                unique_ips.add(packet[IPv6].src)
                unique_ips.add(packet[IPv6].dst)

                for ip in [packet[IPv6].src, packet[IPv6].dst]:
                    if ip in packet_counter:
                        packet_counter[ip] += 1
                    else:
                        packet_counter[ip] = 1

    return sorted(unique_ips), packet_counter
