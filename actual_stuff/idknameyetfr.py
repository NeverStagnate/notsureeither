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


def analyze_packet(packet):
    print(
        f"Packet #{packet['number']:<4} "
        f"timestamp={packet['timestamp']}.{packet['timestamp_p']:06d}  "
        f"captured={packet['cpl']:4} bytes  "
        f"original={packet['opl']:4} bytes"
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
        read_pcap_file(packet)
        packet_count += 1

    print()
    print(f"{packet_count} packets shown")


if __name__ == "__main__":
    main()