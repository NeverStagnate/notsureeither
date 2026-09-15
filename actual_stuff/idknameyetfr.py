from re import L
import argparse
import struct
import sys
from collections import Counter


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

# ARP packet: 28 bytes for the common case (Ethernet + IPv4 addresses)
# bytes
# 0-1     | hardware type: 1 = Ethernet
# 2-3     | protocol type: 0x0800 = IPv4 (same values as Ethernet's ethertype)
# 4       | hardware address length: 6 for MAC addresses
# 5       | protocol address length: 4 for IPv4 addresses
# 6-7     | operation: 1 = request ("who has this IP?"), 2 = reply ("it's me")
# 8-13    | sender MAC
# 14-17   | sender IP
# 18-23   | target MAC (all zeros in a request, since that's what's being asked for)
# 24-27   | target IP
ARP_PACKET_LEN = 28

ARP_OPERATIONS = {
    1: "Request",
    2: "Reply",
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

# IPv6 Datagram Header must be exactly 320 bits (40 bytes)
# bits
# 0-3     | Version: always 6 for IPv6
# 4-11    | Traffic Class: Used to determine packet priority (first 6 bits) and "Explicit Congestion Notification" (ECN) support (last 2 bits)
# 12-31   | Flow Label: Used to identify a sequence of packets that require special handling; usually 0 unless explicitly configured
# 32-47   | Payload Length: The length in bytes of everything that comes after the IPv6 Header, max 65535 bytes
# 48-55   | Next Header: Specifies what comes after the IPv6 Header (TCP, UDP, etc.), replacing the IPv4 "protocol" field
# 56-63   | TTL: Time to live (same as IPv4)
# 64-191  | Source IP Address
# 192-319 | Destination IP Address
IPV6_HEADER_LEN = 40

IPV6_PROTOCOLS = {
    6: "TCP",
    17: "UDP",
    58: "ICMPv6"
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

# ICMP header: first 4 bytes always the same shape, everyone shares this part
# bytes
# 0       | Type: the kind of ICMP message (0=echo reply, 8=echo request, etc.)
# 1       | Code: extra information on error message and type
# 2-3     | Checksum
# 4-7     | Extended header
ICMP_HEADER_MIN_LEN = 8

ICMP_TYPES = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    5: "Redirect Message",
    8: "Echo Request",
    11: "Time Exceeded",
    12: "Parameter problem"
}

# ICMPv6 header is always 4 bytes long
# bytes
# 0       | Type: the kind of ICMPv6 message (128=echo request, 129=echo reply, etc.)
# 1       | Code: further information on errors or message type, usually 0
# 2-3     | Checksum
ICMPV6_HEADER_LEN = 4

# There are several message types for ICMPv6; below are some of the most common ones
# Type 128: An IPv6 equivalent of a ping, used to test reachability 
# Type 129: The response to a message of type 128
# Type 133: Used when a client wants a router advertisement
# Type 134: Response to messages of type 133
# Type 135: Replaces ARP for IPv6, used for address resolution, duplicate address detection, neighbor reachability checks, etc.
# Type 136: Response to messages of type 135
# Type 137: Used by routers to redirect traffic and optimize routing
ICMPV6_TYPES = {
    128: "Echo Request",
    129: "Echo Reply",
    133: "Router Solicitation",
    134: "Router Advertisement",
    135: "Neighbor Solicitation",
    136: "Neighbor Advertisement",
    137: "Redirect"
}
# TLS record header is 5 bytes - wraps every TLS message, handshake or not
# bytes
# 0       | content type: 22 (0x16) = Handshake, 23 = Application Data (encrypted, nothing to parse)
# 1-2     | version: e.g. 0x0301 - historically kept at an old value for compatibility, not the real negotiated version
# 3-4     | length: length of the record's payload (what follows this header)
TLS_RECORD_HEADER_LEN = 5
TLS_CONTENT_TYPE_HANDSHAKE = 22

# handshake message header is 4 bytes, sits INSIDE a TLS record
# bytes
# 0       | handshake type: 1 = ClientHello (what we care about), 2 = ServerHello, etc
# 1-3     | length: 3 bytes (24-bit)
TLS_HANDSHAKE_HEADER_LEN = 4
TLS_HANDSHAKE_TYPE_CLIENT_HELLO = 1

# extension type 0 inside a ClientHello's extensions list = server_name (SNI) -
# this is the plaintext field that reveals which hostname the client is
# connecting to, even though everything after the handshake is encrypted
TLS_EXTENSION_SERVER_NAME = 0

# DNS header is 12 bytes
# bytes
# 0-1     | ID: matches a response back to its quesry
# 2-3     | flags: several fields packed into 16 bits
# 4-5     | QDCOUNT: number of questions
# 6-7     | ANCOUNT: number of answers
# 8-9     | NSCOUNT: number of authority records
# 10-11   | ARCOUNT: number of additional records
#
# payload has variable question and answer amounts based on header
DNS_HEADER_LEN = 12

DNS_TYPES = {
    1: "A",       # IPv4 address
    2: "NS",      # name server
    5: "CNAME",   # alias
    6: "SOA",     # start of authority
    12: "PTR",    # reverse lookup
    15: "MX",     # mail server
    16: "TXT",    # arbitrary text
    28: "AAAA",   # IPv6 address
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

# There are 8 different types of DHCP messages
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
# Option 58 specifies how long until the client should start trying to renew its address
# Option 59 specifies how long until the client should start rebinding in case the original server is down or not responding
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

# DHCPv6 Header is exactly 4 bytes
# bytes
# 0       | Message Type: Specifies the type of DHCPv6 message; 1 = solicit, 2 = advertise, etc.
# 1-3     | Transaction ID: A unique identifier for a DHCPv6 interaction
DHCPV6_HEADER_LEN = 4

# DHCPv6 has 13 main different message types
# Solicit: Multicast message sent when a client does not have an IPv6 address and wants one
# Advertise: A server's reply to a client's Solicit message
# Request: A client's reply to a server's Advertise message requesting an advertised IPv6 address
# Confirm: Used by a client when switching networks or rebooting to confirm their current IPv6 address is still available (not requesting or renewing address)
# Renew: Used by a client to request to keep their current IPv6 address
# Rebind: Used by a client to use another server for DHCPv6 if the original server is not responding
# Reply: Final step of initial address configuration, containing IA_NA, IA_PD, DNS options, etc.
# Release: Used by a client to give up their address/configuration, used when shutting down, changing networks, etc.
# Decline: Used by a client to reject an offered address if the address is a duplicate or unusable in some other way
# Reconfigure: Used by server to notify client that their configuration is no longer valid
# Info Request: Used by a client when it already has an IPv6 address to configure other options like DNS
# Relay Forward: Used when a DHCPv6 message needs to be sent indirectly from client to server via a relay
# Relay Reply: Used when a DHCPv6 message needs to be sent indirectly from server to client via a relay
DHCPV6_MSG_TYPES = {
    1: "Solicit",
    2: "Advertise",
    3: "Request",
    4: "Confirm",
    5: "Renew",
    6: "Rebind",
    7: "Reply",
    8: "Release",
    9: "Decline",
    10: "Reconfigure",
    11: "Info Request",
    12: "Relay Forward",
    13: "Relay Reply",
}

# DHCPv6 options come after the header (first 4 bytes of the DHCPv6 packet)
# No magic number is required for DHCPv6 unlike DHCPv4
# Each option consists of the option number (2 bytes), the value length in bytes (2 bytes), and the actual value (specified by the length)
# Some common options: 
# Option 1  Identifies the client with a DUID (DHCP Unique Identifier), appears in almost every client message
# Option 2  Identifies the server with a DUID, also appears in almost every client message, used to select a server after multiple advertise messages
# Option 3  An ID representing a set of non-temporary IPv6 addresses assigned to a client, along with renewal/rebinding times and other options
# Option 5  The actual address(es) for an IA
# Option 6  Specifies the options that the client wants
# Option 7  Specifies the priority/desirability of a server's offers, on a scale from 0-255 with 255 being highest priority/desirability
# Option 9  Contains a DHCPv6 message, used by relays if client and server are not communicating directly
# Option 13 Communicates the result (success, failure, etc.) of DHCPv6 operation
# Option 14 Allows for a 2-message DHCPv6 flow instead of 4-message; a client gives a solicit message, and server directly returns a reply instead of advertise
# Option 23 Provides IPv6 addresses of DNS recursive resolvers
# Option 24 Provides domain suffixes for name resolution
# Option 25 An ID representing an IPv6 prefix for routers/CPE
# Option 26 The actual prefix for the IA_PD
# Option 32 Tells stateless clients how often to repeat info request
DHCPV6_OPTIONS = {
    1: "Client Identifier",
    2: "Server Identifier",
    3: "IA_NA",  # shorthand for Identity Association for Non-temporary Addresses
    5: "IA Address",
    6: "ORO",  #shorthand for Option Request Option
    7: "Preference",
    9: "Relay Message",
    13: "Status Code",
    14: "Rapid Commit",
    23: "DNS Recursive Name Servers",
    24: "Domain Search List",
    25: "IA_PD",  # shorthand for Identity Association for Prefix Delegation
    26: "IA Prefix",
    32: "Information Refresh Time"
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

    offset = ETHERNET_HEADER_LEN  # in case of ethertype 0x8100 or other circumstances, payload might not be right after 14th byte; offset is used to deal with this
    vlan_tag = False
    if ethertype == 0x8100:  # VLAN tag; we skip this to get the actual ethertype
        vlan_tag = True
        vlan_tci = struct.unpack(">H", data[offset:offset+2])[0]
        ethertype = struct.unpack(">H", data[offset+2:offset+4])[0]
        offset += 4

    return {
        "dest_mac": format_mac(dest_mac_raw),
        "src_mac": format_mac(src_mac_raw),
        "ethertype": ethertype,
        "ethertype_name": ETHERTYPES.get(ethertype, f"unknown (0x{ethertype:04x})"),
        "payload": data[offset:],
        "vlan": vlan_tci if vlan_tag else None
    }


def parse_arp_packet(data):
    if len(data) < ARP_PACKET_LEN:
        raise ValueError("Truncated ARP packet")

    (
        _hw_type,
        _proto_type,
        _hw_addr_len,
        _proto_addr_len,
        operation,
        sender_mac_raw,
        sender_ip_raw,
        target_mac_raw,
        target_ip_raw
    ) = struct.unpack(">HHBBH6s4s6s4s", data[:ARP_PACKET_LEN])

    return {
        "operation": operation,
        "operation_name": ARP_OPERATIONS.get(operation, f"unknown ({operation})"),
        "sender_mac": format_mac(sender_mac_raw),
        "sender_ip": format_ip(sender_ip_raw),
        "target_mac": format_mac(target_mac_raw),
        "target_ip": format_ip(target_ip_raw),
    }


def format_ip(ip_bytes):
    return ".".join(str(i) for i in ip_bytes)

def format_ipv6(ip_bytes):
    return ":".join(f"{(ip_bytes[i] << 8 | ip_bytes[i+1]):04x}" for i in range(0, 16, 2))


def abbreviate_ipv6(ipv6_addr):
    if ipv6_addr == "0000:0000:0000:0000:0000:0000:0000:0000":
        return "::"
    elif ipv6_addr == "0000:0000:0000:0000:0000:0000:0000:0001":
        return "::1"
    groups = ipv6_addr.split(":")
    longest_zero_sequence_len = 0
    longest_zero_sequence_start = -1
    curr_zero_sequence_len = 0
    curr_zero_sequence_start = -1
    for i in range(len(groups)):
        if groups[i] == "0000":
            curr_zero_sequence_len += 1
            if curr_zero_sequence_len == 1:
                curr_zero_sequence_start = i
        else:
            if groups[i][0:3] == "000":
                groups[i] = groups[i][-1]
            elif groups[i][0:2] == "00":
                groups[i] = groups[i][-2:]
            elif groups[i][0] == "0":
                groups[i] = groups[i][-3:]
            if curr_zero_sequence_len > longest_zero_sequence_len:
                longest_zero_sequence_len = curr_zero_sequence_len
                longest_zero_sequence_start = curr_zero_sequence_start
                curr_zero_sequence_len = 0
                curr_zero_sequence_start = -1
        if i == len(groups) - 1 and curr_zero_sequence_len > longest_zero_sequence_len:
            longest_zero_sequence_len = curr_zero_sequence_len
            longest_zero_sequence_start = curr_zero_sequence_start
    
    result = ""
    if longest_zero_sequence_len:
        index = 0
        while index < len(groups):
            if index == longest_zero_sequence_start:
                index += longest_zero_sequence_len
                result += ":"
                continue
            result += f":{groups[index]}"
            index += 1
        return result[1:]
    else:
        result = ":".join(groups)
    return result
 

def parse_ip_header(data):
    if len(data) < IP_HEADER_MIN_LEN:
        raise ValueError("Truncated ip header")

    (
        version_ihl, 
        _tos, 
        total_len, 
        _identification, 
        _flags_frag, 
        ttl, 
        protocol, 
        _checksum, 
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

def parse_ipv6_header(data):
    if len(data) < IPV6_HEADER_LEN:
        raise ValueError("Packet too short for IPv6")
    
    (
        ver_tc_fl, 
        payload_len, 
        next_header, 
        ttl, 
        src_ip_raw, 
        dst_ip_raw
    ) = struct.unpack("!IHBB16s16s", data[:40])

    version = (ver_tc_fl >> 28) & 0xF
    traffic_class = (ver_tc_fl >> 20) & 0xFF
    flow_label = ver_tc_fl & 0xFFFFF
    src_ip = format_ipv6(src_ip_raw)
    dst_ip = format_ipv6(dst_ip_raw)

    return {
        "version": version,
        "traffic_class": traffic_class,
        "flow_label": flow_label,
        "payload_length": payload_len,
        "next_header": next_header,
        "protocol_label": IPV6_PROTOCOLS.get(next_header, f"unknown ({next_header})"),
        "ttl": ttl,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "payload": data[40:],  # everything after the header
    }

def parse_udp_header(data):
    if len(data) < UDP_HEADER_LEN:
        raise ValueError("Truncated UDP header")
 
    (
        src_port, 
        dst_port, 
        length, 
        _checksum
    ) = struct.unpack(">HHHH", data[:UDP_HEADER_LEN])
 
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
        "payload": data[UDP_HEADER_LEN:],
    }

def parse_icmp_header(data):
    if len(data) < ICMP_HEADER_MIN_LEN:
        raise ValueError("Truncated ICMP header")

    (
        icmp_type,
        code,
        _checksum,
        identifier,
        sequence
    ) = struct.unpack(">BBHHH", data[:ICMP_HEADER_MIN_LEN])

    return {
        "type": icmp_type,
        "type_name": ICMP_TYPES.get(icmp_type, f"unknown ({icmp_type})"),
        "code": code,
        "identifier": identifier,
        "sequence": sequence,
        "payload": data[ICMP_HEADER_MIN_LEN:],
    }

def parse_icmpv6_header(packet):
    if len(packet) < ICMPV6_HEADER_LEN:
        raise ValueError("Truncated ICMP header")

    icmp_type = packet[0]
    icmp_code = packet[1]
    checksum  = int.from_bytes(packet[2:4], "big")
    payload   = packet[4:]

    return {
        "type": icmp_type,
        "type_name": ICMPV6_TYPES.get(icmp_type, "Unknown"),
        "code": icmp_code,
        "checksum": checksum,
        "payload": payload,
    }

def parse_dns_name(message, offset):
    # important note
    # DNS does not store domain as a normal string
    # ex. google.com is not 'google.com' but 06 google 03 com 00
    # number says the next [blank] characters are part of the name
    labels = []

    while True:
        length = message[offset]

        if length == 0: # the 0 means 0 characters are next, basically the end
            offset += 1 # makes sure that offset is incremented to the section after the name instead of stopping at 00
            break

        elif (length & 0xC0) == 0xC0: # DNS has a rule: if the first 2 bits are 1's then its not a length, it's a pointer
            pointer_bytes = message[offset:offset + 2] # the next 2 characters represent the location where the next characters are
            pointer = struct.unpack(">H", pointer_bytes)[0] # gets an integer out of the bytes 
            pointer_offset = pointer & 0x3FFF # gets rid of the first 2 bytes to get the actual offset

            pointed_name, _pointed_end = parse_dns_name(message, pointer_offset)
            labels.append(pointed_name)

            offset += 2 # hops past this pointer to continue on
            break
        else: # the regular case
            label_bytes = message[offset + 1: offset + 1 + length]
            labels.append(label_bytes.decode("ascii", errors="replace"))
            offset += 1 + length

    return ".".join(labels), offset


def parse_dns_question(message, offset):
    name, offset = parse_dns_name(message, offset)
    qtype, _qclass = struct.unpack(">HH", message[offset:offset + 4])
    offset += 4

    return {
        "name": name,
        "type": qtype,
        "type_name": DNS_TYPES.get(qtype, f"unknown ({qtype})"),
    }, offset


def parse_dns_answer(message, offset):
    name, offset = parse_dns_name(message, offset)

    (
        rtype, 
        _rclass, 
        ttl, 
        rdlength
    ) = struct.unpack(">HHIH", message[offset:offset + 10])
    offset += 10

    rdata_raw = message[offset:offset + rdlength]

    # IMPORTANT!!!!!!!! ONLY COMMON CASES HERE
    if rtype == 1 and rdlength == 4:  # A
        rdata = format_ip(rdata_raw) # IPv4
    elif rtype == 28 and rdlength == 16:  # AAAA
        rdata = ":".join(rdata_raw.hex()[i:i + 4] for i in range(0, 32, 4)) # IPv6 Note: use IPv6 format for eventual implementation
    elif rtype == 5:
        rdata, _cname_end = parse_dns_name(message, offset)
    else:
        rdata = rdata_raw.hex()

    offset += rdlength

    return {
        "name": name,
        "type": rtype,
        "type_name": DNS_TYPES.get(rtype, f"unknown ({rtype})"),
        "ttl": ttl,
        "rdata": rdata,
    }, offset


def parse_dns_message(data):
    if len(data) < DNS_HEADER_LEN:
        raise ValueError("Truncated DNS message")

    (
        dns_id,
        flags,
        qdcount,
        ancount,
        _nscount,
        _arcount
    ) = struct.unpack(">HHHHHH", data[:DNS_HEADER_LEN])

    qr = (flags >> 15) & 0x1        # checks the first bit if its a query (0) or response (1)
    _opcode = (flags >> 11) & 0xF
    rcode = flags & 0xF             # if this is 0, there is no error

    offset = DNS_HEADER_LEN

    questions = []
    for i in range(qdcount):
        question, offset = parse_dns_question(data, offset)
        questions.append(question)

    answers = []
    for i in range(ancount):
        answer, offset = parse_dns_answer(data, offset)
        answers.append(answer)

    return {
        "id": dns_id,
        "is_response": bool(qr),
        "rcode": rcode,
        "questions": questions,
        "answers": answers,
    }


def parse_tcp_header(data):
    if len(data) < TCP_HEADER_MIN_LEN:
        raise ValueError("Truncated TCP header")
 
    (
        src_port, 
        dst_port, 
        seq_num, 
        ack_num, 
        data_offset_reserved, 
        flags_byte, 
        _window, 
        _checksum, 
        _urgent_ptr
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

def parse_sni_extension(ext_data):
    # server_name extension body:
    # 0-1     | server name list length
    # 2       | name type
    # 3-4     | name length
    # 5-x     | the hostname itself, plain ASCII, no further nesting
    if len(ext_data) < 5:
        return None

    (_list_len, 
     name_type, 
     name_len) = struct.unpack(">HBH", ext_data[:5])

    if name_type != 0:  # not a host_name entry, nothing we handle
        return None

    hostname_bytes = ext_data[5:5 + name_len]
    return hostname_bytes.decode("ascii", errors="replace")

def parse_client_hello(data):
    if len(data) < 2 + 32 + 1:
        raise ValueError("Truncated TLS ClientHello")

    offset = 0
    (client_version,) = struct.unpack(">H", data[offset:offset + 2])
    offset += 2

    offset += 32  # random bytes

    session_id_len = data[offset]
    offset += 1 + session_id_len  # skip the session ID itself too

    (cipher_suites_len,) = struct.unpack(">H", data[offset:offset + 2])
    offset += 2 + cipher_suites_len

    compression_methods_len = data[offset]
    offset += 1 + compression_methods_len

    sni_hostname = None

# extensions are optional but almost all ClientHello have one
    if offset + 2 <= len(data):
        (extensions_len,) = struct.unpack(">H", data[offset:offset + 2])
        offset += 2
        extensions_end = offset + extensions_len

        while offset < extensions_end:
            if offset + 4 > len(data):
                break  # Prevent buffer underflow from malformed or truncated extensions
            ext_type, ext_len = struct.unpack(">HH", data[offset:offset + 4])
            offset += 4
            
            if offset + ext_len > len(data):
                break  # Prevent reading past the end of the packet data
                
            ext_data = data[offset:offset + ext_len]
            offset += ext_len

            if ext_type == TLS_EXTENSION_SERVER_NAME:
                sni_hostname = parse_sni_extension(ext_data)
                
    return {
        "client_version": client_version,
        "sni_hostname": sni_hostname,
    }

def parse_tls_client_hello(data):
    # we only care about the first message, even if it is a series
    if len(data) < TLS_RECORD_HEADER_LEN:
        raise ValueError("Truncated TLS record")

    content_type, _version, record_len = struct.unpack(">BHH", data[:TLS_RECORD_HEADER_LEN])

    if content_type != TLS_CONTENT_TYPE_HANDSHAKE:
        return None

    handshake_data = data[TLS_RECORD_HEADER_LEN:TLS_RECORD_HEADER_LEN + record_len]
    if len(handshake_data) < TLS_HANDSHAKE_HEADER_LEN:
        raise ValueError("Truncated TLS handshake message")

    handshake_type = handshake_data[0]
    handshake_len = int.from_bytes(handshake_data[1:4], "big") # did not use struct, too odd a size

    if handshake_type != TLS_HANDSHAKE_TYPE_CLIENT_HELLO:
        return None

    client_hello_body = handshake_data[TLS_HANDSHAKE_HEADER_LEN:TLS_HANDSHAKE_HEADER_LEN + handshake_len]
    return parse_client_hello(client_hello_body)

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
    print(f"  DHCP {DHCP_TYPES[opts[53][0]]} Message:")
    print("  Transaction ID:", hex(fields["xid"]))
    print("  DHCP Options: \n    Some options may not be available for display. \n", 
    "   Visit https://www.cisco.com/c/en/us/td/docs/net_mgmt/prime/network_registrar/11-0/dhcp/guide/DHCP_Guide/DHCP_Guide_appendix_01101.pdf for more information.")
    for option_number, option_value in opts.items():
        if option_number != 53:
            format_dhcp_options(option_number, option_value)

def parse_dhcpv6(packet):
    if len(packet) < DHCPV6_HEADER_LEN:
        raise ValueError("DHCPv6 packet too short")

    msg_type = packet[0]
    transaction_id = int.from_bytes(packet[1:4], "big")

    options = {}
    offset = 4

    while offset + 4 <= len(packet):
        opt_code, opt_len = struct.unpack("!HH", packet[offset:offset+4])
        offset += 4

        if offset + opt_len > len(packet):
            break  # malformed or truncated

        opt_value = packet[offset:offset+opt_len]
        offset += opt_len

        options[opt_code] = opt_value
    options = {option_number: options[option_number] for option_number in sorted(options.keys())}  # sort the options in ascending order
    return (msg_type, transaction_id, options)

def format_dhcpv6_options(option_number, option_value):
    option_name = DHCPV6_OPTIONS.get(option_number, '')
    if not option_name:
        print(f"    Option {option_number} is not available here.")
        return

    output = None
    if option_number in (1, 2):
        duid_type = int.from_bytes(option_value[0:2], "big")
        duid_data = option_value[2:].hex()
        print(f"    {option_number} ({option_name}): duid_type={duid_type}  duid={duid_data}")
    elif option_number == 3:
        iaid = int.from_bytes(option_value[0:4], "big")
        t1 = int.from_bytes(option_value[4:8], "big")
        t2 = int.from_bytes(option_value[8:12], "big")
        print(f"    {option_number} ({option_name}): IAID={iaid}  renewal_time={t1}  rebinding_time={t2}")
    elif option_number == 5:
        ipv6_addr = format_ipv6(option_value[0:16])
        preferred = int.from_bytes(option_value[16:20], "big")
        valid = int.from_bytes(option_value[20:24], "big")
        print(f"    {option_number} ({option_name}): address={abbreviate_ipv6(ipv6_addr)}  preferred_lifetime={preferred}  valid_lifetime={valid}")
    elif option_number == 6:
        output = [
            int.from_bytes(option_value[i:i+2], "big")
            for i in range(0, len(option_value), 2)
        ]
        print(f"    {option_number} ({option_name}): option_list={output}")
    elif option_number == 7:
        print(f"    {option_number} ({option_name}): {option_value[0]}")
    elif option_number == 9:
        inner_message = option_value
        if len(inner_message) >= 4:
            inner_message_type, inner_transaction_id, inner_options = parse_dhcpv6(option_value)
            print(f"    {option_number} ({option_name}): relay_msg_type={inner_message_type}",
            f"  relay_transaction_id={inner_transaction_id}",
            f"  relay_options_count={len(inner_options)}",
            f"  preview={inner_message[:12].hex()}")
        else:
            print(f"    {option_number} ({option_name}): Empty relay message")
    elif option_number == 13:
        code = int.from_bytes(option_value[0:2], "big")
        msg = option_value[2:].decode(errors="ignore")
        print(f"    {option_number} ({option_name}): status_code={code}  message={msg}")
    elif option_number == 14:
        print(f"    {option_number} ({option_name}): True")
    elif option_number == 23:
        output = [
            format_ipv6(option_value[i:i+16])
            for i in range(0, len(option_value), 16)
        ]
        print(f"    {option_number} ({option_name}): {output}")
    elif option_number == 24:
        domains = []
        i = 0
        while i < len(option_value):
            l = option_value[i]
            if l == 0:
                break
            i += 1
            domains.append(option_value[i:i+l].decode(errors="ignore"))
            i += l
        output = ".".join(domains)
        
    elif option_number == 25:
        iaid = int.from_bytes(option_value[0:4], "big")
        t1 = int.from_bytes(option_value[4:8], "big")
        t2 = int.from_bytes(option_value[8:12], "big")
        print(f"    {option_number} ({option_name}): IAID={iaid}  renewal_time={t1}  rebinding_time={t2}")
        output = {
            "iaid": iaid,
            "t1": t1,
            "t2": t2,
        }
    elif option_number == 26:
        preferred = int.from_bytes(option_value[0:4], "big")
        valid = int.from_bytes(option_value[4:8], "big")
        prefix_len = option_value[8]
        prefix = format_ipv6(option_value[9:25])
        print(f"    {option_number} ({option_name}): prefix={abbreviate_ipv6(prefix)}/{prefix_len}  preferred_lifetime={preferred}  valid_lifetime={valid}")
    elif option_number == 32:
        output = int.from_bytes(option_value, "big")
        print(f"    {option_number} ({option_name}): {output}")

def analyze_dhcpv6(packet):
    msg_type, transaction_id, options = parse_dhcpv6(packet)
    print(f"  DHCPv6 {DHCPV6_MSG_TYPES.get(msg_type, 'Unknown')} Message:")
    print(f"  Transaction ID: {transaction_id}")
    
    if options != {}:
        print("  DHCPv6 Options:")
        print("    Some options may not be available for display. Visit RFC 8415 for full DHCPv6 option definitions.")
        for option_number, option_value in options.items():
            format_dhcpv6_options(option_number, option_value)

class PacketStats:
    def __init__(self):
        self.protocol_counts = Counter()
        self.src_ip_counts = Counter()
        self.dst_ip_counts = Counter()
        self.dst_port_counts = Counter()
        self.bytes_by_src_ip = Counter()

    def __bool__(self):
        return bool(self.protocol_counts) or bool(self.src_ip_counts) or bool(self.dst_ip_counts) or bool(self.dst_port_counts) or bool(self.bytes_by_src_ip)

# counts the packets that have the same 2 endpoints
class FlowTracker:
    def __init__(self):
        self.flows = {}  # creates one entry for every "flow"

    def _make_key(self, proto, ip_a, port_a, ip_b, port_b):
        endpoint_a = (ip_a, port_a)
        endpoint_b = (ip_b, port_b)
        if endpoint_a <= endpoint_b:
            return (proto, endpoint_a, endpoint_b)
        return (proto, endpoint_b, endpoint_a)

    def _tcp_state(self, flags_seen):
        if "RST" in flags_seen:
            return "RESET"
        if "FIN" in flags_seen:
            return "CLOSING"
        if "SYN" in flags_seen and "ACK" in flags_seen:
            return "ESTABLISHED"
        if "SYN" in flags_seen:
            return "SYN_SENT"
        return "ACTIVE"

    def record(self, proto, src_ip, src_port, dst_ip, dst_port, num_bytes, timestamp, tcp_flags=None):
        key = self._make_key(proto, src_ip, src_port, dst_ip, dst_port)

        if key not in self.flows:
            self.flows[key] = {
                "proto": proto,
                "endpoints": (key[1], key[2]),
                "packet_count": 0,
                "byte_count": 0,
                "first_seen": timestamp,
                "last_seen": timestamp,
                "tcp_flags_seen": set(),
                "state": "ACTIVE",
            }

        flow = self.flows[key]
        flow["packet_count"] += 1
        flow["byte_count"] += num_bytes
        flow["last_seen"] = timestamp

        if tcp_flags:
            flow["tcp_flags_seen"] |= tcp_flags # bitwise OR
            flow["state"] = self._tcp_state(flow["tcp_flags_seen"])

def handle_transport_layer(payload, protocol_num, ip_version, src_ip, dst_ip, stats, flow_tracker, timestamp, packet_opl):
    # TCP/UDP/DNS/TLS parsing, ip blind
    # returns none if ICMPv4 or v6 - those are different, ip specific, protocols
    
    protocol_label = None

    if protocol_num == 6:  # TCP
        tcp = parse_tcp_header(payload)
        print(
            f"  TCP: port {tcp['src_port']} -> {tcp['dst_port']}  "
            f"flags=[{tcp['flags_summary']}]  "
            f"seq={tcp['seq_num']}  ack={tcp['ack_num']}"
        )
        stats.dst_port_counts[tcp["dst_port"]] += 1

        seen_flags = {name for name, is_set in tcp["flags"].items() if is_set}
        flow_tracker.record(
            "TCP", src_ip, tcp["src_port"], dst_ip, tcp["dst_port"],
            packet_opl, timestamp, tcp_flags=seen_flags,
        )

        # quick check to increase performance
        if tcp["payload"][:1] == b"\x16":
            client_hello = parse_tls_client_hello(tcp["payload"])
            if client_hello is not None and client_hello["sni_hostname"]:
                print(f"  TLS: ClientHello  sni={client_hello['sni_hostname']}")

    elif protocol_num == 17:  # UDP
        udp = parse_udp_header(payload)
        print(
            f"  UDP: port {udp['src_port']} -> {udp['dst_port']}  "
            f"length={udp['length']}"
        )
        stats.dst_port_counts[udp["dst_port"]] += 1
        flow_tracker.record(
            "UDP", src_ip, udp["src_port"], dst_ip, udp["dst_port"],
            packet_opl, timestamp,
        )

        if udp["src_port"] == 53 or udp["dst_port"] == 53:  # DNS
            dns = parse_dns_message(udp["payload"])
            direction = "Response" if dns["is_response"] else "Query"
            print(f"  DNS: {direction}  id={dns['id']}  rcode={dns['rcode']}")
            for q in dns["questions"]:
                print(f"    Q: {q['name']} (type={q['type_name']})")
            for a in dns["answers"]:
                print(f"    A: {a['name']} -> {a['rdata']} (type={a['type_name']}, ttl={a['ttl']})")
            protocol_label = "DNS"

        if ip_version == 4 and (udp["src_port"], udp["dst_port"]) in [(67, 68), (68, 67)]:  # DHCP
            analyze_dhcp(udp['payload'])
            protocol_label = "DHCP"
        elif ip_version == 6 and (udp["src_port"], udp["dst_port"]) in [(546, 547), (547, 546)]:  # DHCPv6
            analyze_dhcpv6(udp['payload'])
            protocol_label = "DHCPv6"

    elif ip_version == 4 and protocol_num == 1:  # ICMP
        icmp = parse_icmp_header(payload)
        print(
            f"  ICMP: {icmp['type_name']} (type={icmp['type']}, code={icmp['code']})  "
            f"id={icmp['identifier']}  seq={icmp['sequence']}"
        )

    elif ip_version == 6 and protocol_num == 58:  # ICMPv6
        icmpv6 = parse_icmpv6_header(payload)
        print(f"  ICMPv6: type={icmpv6['type']} ({icmpv6['type_name']}) code={icmpv6['code']}")

    return protocol_label

def analyze_packet(packet, statsv4, statsv6, flow_tracker):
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

    protocol_label = eth["ethertype_name"]
    # real elapsed time in seconds, built from the pcap packet timestamp -
    # needed for flow duration
    timestamp = packet["timestamp"] + packet["timestamp_p"] / 1_000_000

    if eth["ethertype"] == 0x0800:  # IPv4
        ip = parse_ip_header(eth["payload"])
        print(
            f"  IP: {ip['src_ip']} -> {ip['dst_ip']}  "
            f"protocol={ip['protocol_name']}  ttl={ip['ttl']}  "
            f"header_len={ip['header_len']} bytes"
        )

        protocol_label = ip["protocol_name"]
        statsv4.src_ip_counts[ip["src_ip"]] += 1
        statsv4.dst_ip_counts[ip["dst_ip"]] += 1
        statsv4.bytes_by_src_ip[ip["src_ip"]] += packet["opl"]

        label = handle_transport_layer(
            ip["payload"], ip["protocol"], 4, ip["src_ip"], ip["dst_ip"],
            statsv4, flow_tracker, timestamp, packet["opl"],
        )
        if label is not None:
            protocol_label = label
    
    elif eth["ethertype"] == 0x86DD:  # IPv6
        ip = parse_ipv6_header(eth["payload"])
        print(
            f"  IP: {abbreviate_ipv6(ip['src_ip'])} -> {abbreviate_ipv6(ip['dst_ip'])}  "
            f"protocol={ip['protocol_label']}  ttl={ip['ttl']}  "
        )

        next_header, protocol_label = ip["next_header"], ip["protocol_label"]
        statsv6.src_ip_counts[abbreviate_ipv6(ip["src_ip"])] += 1
        statsv6.dst_ip_counts[abbreviate_ipv6(ip["dst_ip"])] += 1
        statsv6.bytes_by_src_ip[abbreviate_ipv6(ip["src_ip"])] += packet["opl"]

        label = handle_transport_layer(
            ip["payload"], next_header, 6, abbreviate_ipv6(ip["src_ip"]), abbreviate_ipv6(ip["dst_ip"]),
            statsv6, flow_tracker, timestamp, packet["opl"],
        )
        if label is not None:
            protocol_label = label

    elif eth["ethertype"] == 0x0806:  # ARP
        arp = parse_arp_packet(eth["payload"])
        print(
            f"  ARP: {arp['operation_name']}  "
            f"{arp['sender_ip']} ({arp['sender_mac']}) -> "
            f"{arp['target_ip']} ({arp['target_mac']})"
        )
    if eth["ethertype"] == 0x0800 or eth["ethertype"] == 0x0806:
        statsv4.protocol_counts[protocol_label] += 1
    else:
        statsv6.protocol_counts[protocol_label] += 1


def print_statsv4_summary(stats):
    print()
    print("-" * 50)
    print("IPv4 Traffic Summary")

    print("\nProtocol Counts:")
    for protocol, count in stats.protocol_counts.most_common():
        print(f"  {protocol:<10} {count}")

    print("\nTop 5 source IPs (by packet count):")
    for ip, count in stats.src_ip_counts.most_common(5):
        print(f"  {ip:<16} {count} packets  ({stats.bytes_by_src_ip[ip]} bytes)")

    print("\nTop 5 destination IPs (by packet count):")
    for ip, count in stats.dst_ip_counts.most_common(5):
        print(f"  {ip:<16} {count} packets")

    print("\nTop 5 destination ports:")
    for port, count in stats.dst_port_counts.most_common(5):
        print(f"  {port:<6} {count} packets")

def print_statsv6_summary(stats):
    print()
    print("-" * 50)
    print("IPv6 Traffic Summary")

    print("\nProtocol Counts:")
    for protocol, count in stats.protocol_counts.most_common():
        print(f"  {protocol:<10} {count}")

    print("\nTop 5 source IPs (by packet count):")
    for ip, count in stats.src_ip_counts.most_common(5):
        print(f"  {ip:<16} {count} packets  ({stats.bytes_by_src_ip[ip]} bytes)")

    print("\nTop 5 destination IPs (by packet count):")
    for ip, count in stats.dst_ip_counts.most_common(5):
        print(f"  {ip:<16} {count} packets")

    print("\nTop 5 destination ports:")
    for port, count in stats.dst_port_counts.most_common(5):
        print(f"  {port:<6} {count} packets")


def print_flow_summary(flow_tracker, limit=10):
    print()
    print("-" * 100)
    print(f"Top {limit} Flows")

    sorted_flows = sorted(
        flow_tracker.flows.values(),
        key=lambda f: f["byte_count"],
        reverse=True
    )

    for flow in sorted_flows[:limit]:
        (ip_a, port_a), (ip_b, port_b) = flow["endpoints"]
        duration = flow["last_seen"] - flow["first_seen"]
        state_str = f"  state={flow['state']}" if flow["proto"] == "TCP" else ""

        endpoints = f"{ip_a}:{port_a} <-> {ip_b}:{port_b}"

        print(
            f"  {flow['proto']:<4} "
            f"{endpoints:<43} "
            f"{flow['packet_count']:>5} packets  "
            f"{flow['byte_count']:>8} bytes  "
            f"duration={duration:>6.3f}s"
            f"{state_str}"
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
    parser.add_argument(
        "-fn", "--flimit",
        type=int,
        default=10,
        help="Only display the top N flows (default: 10)",
    )

    args = parser.parse_args()

    packet_count = 0
    statsv4 = PacketStats()
    statsv6 = PacketStats()
    flow_tracker = FlowTracker()
    for packet in read_pcap_file(args.filepath):
        if args.limit is not None and packet_count >= args.limit:
            print(f"(stopped after --limit {args.limit}; more packets remain in file)")
            break
        analyze_packet(packet, statsv4, statsv6, flow_tracker)
        packet_count += 1

    print()
    print(f"{packet_count} packets shown")
    if statsv4:
        print_statsv4_summary(statsv4)
    if statsv6:
        print_statsv6_summary(statsv6)
    if flow_tracker.flows:
        print_flow_summary(flow_tracker, args.flimit)


if __name__ == "__main__":
    main()