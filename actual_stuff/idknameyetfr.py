import argparse
import struct
import sys


# pcap file header is 24 bytes long
# bytes
# 0-3     | magic number: can be either 0xA1B2C3D4 (seconds and microseconds) or 0xA1B23C4D (seconds and nanoseconds)
# 4-5     | major version: x as in version x.4 if version is 2.4
# 6-7     | minor version: x as in version 2.x if version is 2.4
# 8-11    | reserved1: should be filled with 0 by pcap writers
# 12-15   | reserved2: should be filled with 0 by pcap writers
# 16-19   | snaplen: indicates max # of octets captured in each packet. wil not capture anything past this length in the file.
# 20-23   | linktype: changes how the packet bytes would be interpreted
FILE_HEADER_LEN = 24

# packet record
# bytes
# 0-3     | timestamp: seconds
# 4-7     | timestamp: either micro or nano seconds (determined by magic number in pcap file header)
# 8-11    | captured packet length: how many bytes captured from packet
# 12-15   | original packet length: the length of the packet when sent
# 16-x    | packet data: the data
PACKET_HEADER_LEN = 16

# ethernet header is 14 bytes long
# bytes
# 0-5     | destination MAC: who the frame is addressed to
# 6-11    | source MAC: who sent the frame
# 12-13   | ethertype: what protocol comes next (0x0800 = IPv4, 0x0806 = ARP, 0x86DD = IPv6)
ETHERNET_HEADER_LEN = 14

ETHERTYPES = {
    0x0800: "IPv4",
    0x86DD: "IPv6",
    0x0806: "ARP",
}

# IPv4 Datagram Header can be 20-60 bytes
# bytes
# 0       | version (top 4 bits) + header length (bottom 4 bits)
# 1       | type of service: not used often
# 2-3     | total length: min 20 bytes, max 65535
# 4-5     | identification: unique packet id, helps identify fragments of the datagram
# 6-7     | flags (top 3 bits): respectively - null bit, don't fragment, morefragments; 
# fragment offset (bottom 13 bits): # of data bytes od head of current fragment
# 8       | ttl: time to live
# 9       | protocol: which protocol comes next
# 10-11   | header checksum: 16 bites to check packet integrity
# 12-15   | source IP
# 16-19   | destination IP
# 19-59   | option: info sich as source route and record route
IP_HEADER_MIN_LEN = 20
 
IP_PROTOCOLS = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

# UDP header is 8 bytes
# bytes
# 0-1     | source port #
# 2-3     | destination port #
# 4-5     | total length of the datagram
# 6-7     | checksum - to check for errors (optional in IPv4, mandatory in IPv6)
UDP_HEADER_LEN = 8

# TCP header can be 20-60 bytes
# bytes
# 0-2     | source port #
# 2-4     | destination port #
# 4-8     | sequence number: for byte reassembly
# 8-12    | acknowledgment number: acknowledges up to which byte the data has been fully received
# 12      | data offset (top 4 bits) + reserved (bottom 4 bits which continue to eat the top 2 bits of byte 13)
# 13      | flags: one bit each for URG, ACK, PSH, RST, SYN, FIN (bottom 6 bits used)
# 14-16   | window size: size of the data sent, not including header
# 16-18   | checksum: for error control, mandatory
# 18-20   | urgent pointer: valid only if URG flag is set. points to data that is urgently required
# 21-59   | options
TCP_HEADER_MIN_LEN = 20
 
# bit positions of each flag within the flags byte, from the TCP spec.
# e.g. SYN is bit 1 (value 0x02), ACK is bit 4 (value 0x10)
TCP_FLAG_BITS = {
    "FIN": 0x01,
    "SYN": 0x02,
    "RST": 0x04,
    "PSH": 0x08,
    "ACK": 0x10,
    "URG": 0x20,
}

# A BootP packet contains a 236-byte header and the additional DHCP options after the header
# BootP packet bytes:
# 0       | Operation Code (op): 1 = request, 2 = reply
# 1       | Hardware Type (htype): 1 = Ethernet
# 2       | Hardware Address Length (hlen): 6 for MAC addresses
# 3       | Relay Hops (hops): usually 0
# 4-7     | Transaction ID (xid): A random number to match requests with responses
# 8-9     | Seconds (secs): the number of seconds since the client requested an IP (usually 0)
# 10-11   | Broadcast flags (flags): 0x0000 means client can receive unicast replies, 0x8000 means client wants broadcast replies
# 12-15   | Client IP Address (ciaddr): this is the IP address for the device when renewing an IP; this is 0.0.0.0 for an initial DHCP request
# 16-19   | Your IP Address (yiaddr): this is the IP address assigned to the requesting device (0.0.0.0 in request packets)
# 20-23   | Server IP Address (siaddr): The BootP server's or sometimes the DHCP server's IP; usually 0.0.0.0
# 24-27   | Relay Agent IP Address (giaddr): IP address of intermediate devices; usually 0.0.0.0 due to 0 hops
# 28-43   | Client Hardware Address (chaddr): Contains the hardware address of the client plus zero bytes for padding
# 44-107  | Optional Server Hostname (sname): Name of the BootP server; usually not used anymore by DHCP servers
# 108-235 | Boot File Name (file): Name of the BootP file; typically not used anymore by DHCP servers
# 236+    | DHCP options
BOOTP_HEADER_MIN_LEN = 236

# There are different types of DHCP types
# Discover: Used when a device first obtains an IP address (broadcast)
# Offer: Used when a server responds to a Discover with an available IP address along with DNS, a default gateway, a lease time, etc. (usually broadcasted)
# Request: A request can be used to accept an Offer, renew a current IP, or rebind to a different server if the original one doesn't respond
# Decline: This is used when a client detects that an offered IP is already in use (very rarely used)
# ACK (Acknowledge): This is for when the server confirms the Request
# NAK (Not Acknowledged): This is for if the client requests or tries to renew an invalid IP address or if another reason prevents the client from getting an address
# Release: This is for when a client voluntarily gives up its IP
# Inform: This is for when a client already has an IP and wants to configure details like DNS, default gateway, etc.
DHCP_TYPES = {
    1: "Discover",
    2: "Offer",
    3: "Request",
    4: "Decline",
    5: "ACK",
    6: "NAK",
    7: "Release",
    8: "Inform"
}

# DHCP options come after the BootP header and help to make additional configurations to the DHCP request
# The options must start with the magic numbers 63 82 53 63 to work
# Each option consists of the option number (1 byte), the value length in bytes (1 byte), and the actual value (specified by the length)
# Some common options:
# Option 1  specifies the subnet mask
# Option 3  specifies the default gateway
# Option 6  specifies DNS Server addresses
# Option 50 specifies the requested IP address to renew its current address or request a specfic address
# Option 51 specifies the length of IP Address lease in seconds
# Option 53 specifies the message type (Explained above in the DHCP_TYPES object)
# Option 54 specifies the IP Address of the DHCP Server
# Option 55 specifies configuration values
# Option 58 specifies when the client should start renewing its address
# Option 59 specifies when the client should start rebinding in case the original server is down
# More options can be found at https://www.cisco.com/c/en/us/td/docs/net_mgmt/prime/network_registrar/11-0/dhcp/guide/DHCP_Guide/DHCP_Guide_appendix_01101.pdf
DHCP_OPTIONS = {
    1: "Subnet Mask",
    3: "Routers on Subnet (Default Gateway)",
    6: "DNS Servers",
    50: "DHCP Requested Address", 
    51: "DHCP Lease Time", 
    53: "DHCP Message Type",
    54: "DHCP Server Identifier",
    55: "DHCP Parameter Request List",
    58: "DHCP Renewal Time",
    59: "DHCP Rebinding Time"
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


def parse_udp_header(data):
    if len(data) < UDP_HEADER_LEN:
        raise ValueError(f"Truncated UDP header")
 
    (
        src_port, 
        dst_port, 
        length, 
        checksum
    ) = struct.unpack(">HHHH", data[:UDP_HEADER_LEN])
 
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
        "payload": data[UDP_HEADER_LEN:],
    }


def parse_tcp_header(data):
    if len(data) < TCP_HEADER_MIN_LEN:
        raise ValueError(f"Truncated TCP header")
 
    (
        src_port, 
        dst_port, 
        seq_num, 
        ack_num, 
        data_offset_reserved, 
        flags_byte, 
        window, 
        checksum, 
        urgent_ptr
    ) = struct.unpack(">HHIIBBHHH", data[:TCP_HEADER_MIN_LEN])
 
    data_offset = data_offset_reserved >> 4
    header_len = data_offset * 4 # bytes to bits
 
    flags = {}
    for name, bit in TCP_FLAG_BITS.items():
        if flags_byte & bit:
            flags[name] = True
        else:
            flags[name] = False
 
    flags_set = []
    for name, is_set in flags.items():
        if is_set:
            flags_set.append(name)

    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "seq_num": seq_num,
        "ack_num": ack_num,
        "header_len": header_len,
        "flags": flags,
        "flags_summary": ",".join(flags_set),
        "payload": data[header_len:],
    }

def parse_bootp(data):
    if len(data) < BOOTP_HEADER_MIN_LEN:
        raise ValueError("Payload too short for BOOTP")
    
    (
        op,
        htype,
        hlen,
        hops,
        xid,
        secs,
        flags,
        ciaddr,
        yiaddr,
        siaddr,
        giaddr,
        chaddr,
        sname,
        file
    ) = struct.unpack("!BBBBIHHIIII16s64s128s", data[:236])

    return {
        "op": op,
        "htype": htype,
        "hlen": hlen,
        "hops": hops,
        "xid": xid,
        "secs": secs,
        "flags": flags,
        "ciaddr": ciaddr,
        "yiaddr": yiaddr,
        "siaddr": siaddr,
        "giaddr": giaddr,
        "chaddr": chaddr,
        "sname": sname,
        "file": file,
        "dhcp_options": data[236:]
    }
    
def parse_dhcp_options(opts):
    if opts[:4] != b"\x63\x82\x53\x63":
        return {}

    i, parsed = 4, {}
    while i < len(opts):
        opt_type = opts[i]

        # Skip padding (0)
        if opt_type == 0:
            i += 1
            continue

        # break out of loop if finished (255)
        if opt_type == 255:
            break

        length = opts[i+1]
        value = opts[i+2:i+2+length]
        parsed[opt_type] = value
        i += 2 + length
    return {option_number: parsed[option_number] for option_number in sorted(parsed.keys())} # return options sorted by number in ascending order

def format_dhcp_options(option_number, option_value):
    option_name = DHCP_OPTIONS.get(option_number, '')
    if not option_name:
        print(f"    Option {option_number} is not available here.")
        return
    output = None
    if option_number in (1, 3, 6, 50, 54): # output is an address or list of addresses
        output = []
        for i in range(0, len(option_value), 4):
            output.append(format_ip(option_value[i:i+4]))
    elif option_number == 53: # output is DHCP message type
        output = DHCP_TYPES[option_value[0]]
    elif option_number in (51, 58, 59): # output is a time
        output = int.from_bytes(option_value, "big")
    elif option_number == 55: # output is a list of ints
        output = [option_value[i] for i in range(len(option_value))]    
    print(f"    {option_number} ({option_name}): {output}")

def analyze_dhcp(packet):
    fields = parse_bootp(packet)
    opts = parse_dhcp_options(fields["dhcp_options"])
    print("  Client MAC:", format_mac(fields["chaddr"]))
    print("  Transaction ID:", hex(fields["xid"]))
    print("  DHCP Options: \n    Some options may not be available for display. \n", 
    "   Visit https://www.cisco.com/c/en/us/td/docs/net_mgmt/prime/network_registrar/11-0/dhcp/guide/DHCP_Guide/DHCP_Guide_appendix_01101.pdf for more information.")
    for option_number, option_value in opts.items():
        format_dhcp_options(option_number, option_value)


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

        if ip["protocol"] == 6:  # TCP
            tcp = parse_tcp_header(ip["payload"])
            print(
                f"  TCP: port {tcp['src_port']} -> {tcp['dst_port']}  "
                f"flags=[{tcp['flags_summary']}]  "
                f"seq={tcp['seq_num']}  ack={tcp['ack_num']}"
            )
        elif ip["protocol"] == 17:  # UDP
            udp = parse_udp_header(ip["payload"])

            print(
                f"  UDP: port {udp['src_port']} -> {udp['dst_port']}  "
                f"length={udp['length']}"
                )

            if (udp['src_port'], udp['dst_port']) in [(68, 67), (67, 68)]:  # DHCP
                analyze_dhcp(udp['payload'])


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