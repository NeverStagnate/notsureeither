import argparse
import struct
import sys


# pcap file header is 24 bytes long
# bytes
# 1-4   | magic number: can be either 0xA1B2C3D4 (seconds and microseconds) or 0xA1B23C4D (seconds and nanoseconds)
# 4-6   | major version: x as in version x.4 if version is 2.4
# 6-8   | minor version: x as in version 2.x if version is 2.4
# 8-12  | reserved1: should be filled with 0 by pcap writers
# 12-16 | reserved2: should be filled with 0 by pcap writers
# 16-20 | snaplen: indicates max # of octets captured in each packet. wil not capture anything past this length in the file.
# 20-24 | linktype: changes how the packet bytes would be interpreted
FILE_HEADER_LEN = 24

# packet record
# bytes
# 1-4   | timestamp: seconds
# 5-8   | timestamp: either micro or nano seconds (determined by magic number in pcap file header)
# 8-12  | captured packet length: how many bytes captured from packet
# 12-16 | original packet length: the length of the packet when sent
# 16-x  | packet data: the data
PACKET_HEADER_LEN = 16

# ethernet header is 14 bytes long
# bytes
# 0-6   | destination MAC: who the frame is addressed to
# 6-12  | source MAC: who sent the frame
# 12-14 | ethertype: what protocol comes next (0x0800 = IPv4, 0x0806 = ARP, 0x86DD = IPv6)
ETHERNET_HEADER_LEN = 14

ETHERTYPES = {
    0x0800: "IPv4",
    0x86DD: "IPv6",
    0x0806: "ARP",
}

# IPv4 Datagram Header can be 20-60 bytes
# bytes
# 1     | version (top 4 bits) + header length (bottom 4 bits)
# 2     | type of service: not used often
# 3-4   | total length: min 20 bytes, max 65535
# 5-6   | identification: unique packet id, helps identify fragments of the datagram
# 7-8   | flags (top 3 bits): respectively - null bit, don't fragment, morefragments; 
# fragment offset (bottom 13 bits): # of data bytes od head of current fragment
# 9     | ttl: time to live
# 10    | protocol: which protocol comes next
# 11-12 | header checksum: 16 bites to check packet integrity
# 13-16 | source IP
# 17-20 | destination IP
# 20-60 | option: info sich as source route and record route
IP_HEADER_MIN_LEN = 20
 
IP_PROTOCOLS = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}


def read_pcap_file(filepath):
    with open(filepath, "rb") as f:
        file_header = f.read(FILE_HEADER_LEN)

        magic_number = file_header[0:4]

        if magic_number == b"\xa1\xb2\xc3\xd4":
            endian = ">"
        elif magic_number == b"\xd4\xc3\xb2\xa1":
            endian = "<"
        else:
            raise ValueError(f"Unrecognized magic number: {magic_number.hex()}")

        (
            _magic,
            version_major,
            version_minor,
            _thiszone,
            _sigfigs,
            snaplen,
            network,
        ) = struct.unpack(endian + "IHHiIII", file_header) # middle parameter determines how the following 2 or 4 bytes are interpreted

        print(f"pcap version: {version_major}.{version_minor}")
        print(f"snaplen: {snaplen} bytes")
        print(f"linktype: {network} (1 = Ethernet)")
        print()

        packet_number = 0
        while True:
            packet_header = f.read(PACKET_HEADER_LEN)
            if len(packet_header) == 0:
                break
            if len(packet_header) < PACKET_HEADER_LEN:
                print("Truncated packet header")
                break

            timestamp, timestamp_p, cpl, opl = struct.unpack(endian + "IIII", packet_header)

            packet_data = f.read(cpl)
            if len(packet_data) < cpl:
                print("Truncated packet data")
                break

            packet_number += 1
            # following function gives the following when iter_packets_from_pcap is called
            #but unlike return, does not erase the data after called
            # removes need for global variables which is a no go
            yield {
                "number": packet_number,
                "timestamp": timestamp,
                "timestamp_p": timestamp_p,
                "cpl": cpl,
                "opl": opl,
                "data": packet_data,
            }


def format_mac(mac_bytes): # changes b'\x00\x1a\x2b\x3c\x4d\x5e' into '00:1a:2b:3c:4d:5e'
    hex_str = mac_bytes.hex()
    pairs = [hex_str[i:i + 2] for i in range(0, len(hex_str), 2)] # initializes list where each element is every 2 char
    return ":".join(pairs)


def analyze_ethernet_frame(data):
    (
        dest_mac_raw, 
        src_mac_raw, 
        ethertype
    ) = struct.unpack(">6s6sH", data[:ETHERNET_HEADER_LEN])

    return {
        "dest_mac": format_mac(dest_mac_raw),
        "src_mac": format_mac(src_mac_raw),
        "ethertype": ethertype,
        "ethertype_name": ETHERTYPES.get(ethertype, f"unknown (0x{ethertype:04x})"),
        "payload": data[ETHERNET_HEADER_LEN:],
    }


def format_ip(ip_bytes):
    return ".".join(str(i) for i in ip_bytes)
 

def parse_ip_header(data):
    if len(data) < IP_HEADER_MIN_LEN:
        raise ValueError(f"Truncated ip header")

    (
        version_ihl, 
        tos, 
        total_len, 
        identification, 
        flags_frag, 
        ttl, 
        protocol, 
        checksum, 
        src_ip_raw, 
        dst_ip_raw 
    ) = struct.unpack(">BBHHHBBH4s4s", data[:IP_HEADER_MIN_LEN])
 
    version = version_ihl >> 4 # top 4 bits of the byte
    ihl = version_ihl & 0x0F # bottom 4 bits of the byte
    header_len = ihl * 4  # bytes to bits
 
    return {
        "version": version,
        "header_len": header_len,
        "total_len": total_len,
        "ttl": ttl,
        "protocol": protocol,
        "protocol_name": IP_PROTOCOLS.get(protocol, f"unknown ({protocol})"),
        "src_ip": format_ip(src_ip_raw),
        "dst_ip": format_ip(dst_ip_raw),
        "payload": data[header_len:], # deals with the "options" part of the header
    }


def analyze_packet(packet):
    print(
        f"Packet #{packet['number']:<4} "
        f"timestamp={packet['timestamp']}.{packet['timestamp_p']:06d}  "
        f"captured={packet['cpl']:4} bytes  "
        f"original={packet['opl']:4} bytes"
    )

    eth = analyze_ethernet_frame(packet["data"])
    print(
        f"  Ethernet: {eth['src_mac']} -> {eth['dest_mac']}  "
        f"type={eth['ethertype_name']}"
    )

    if eth["ethertype"] == 0x0800:  # IPv4
        ip = parse_ip_header(eth["payload"])
        print(
            f"  IP: {ip['src_ip']} -> {ip['dst_ip']}  "
            f"protocol={ip['protocol_name']}  ttl={ip['ttl']}  "
            f"header_len={ip['header_len']} bytes"
        )


def main():
    parser = argparse.ArgumentParser(description="Read and summarize a .pcap file") # displays description when -h or --help is used
    parser.add_argument("filepath", help="Path to the .pcap file") # makes sure this argument exists
    parser.add_argument( # creates an optional argument if only the first N packets are needed
        "-n", "--limit",
        type=int,
        default=None,
        help="Only process the first N packets (default: all)",
    )
    args = parser.parse_args()

    packet_count = 0
    for packet in read_pcap_file(args.filepath):
        if args.limit is not None and packet_count >= args.limit:
            print(f"(stopped after --limit {args.limit}; more packets remain in file)")
            break
        analyze_packet(packet)
        packet_count += 1

    print()
    print(f"{packet_count} packets shown")


if __name__ == "__main__":
    main()