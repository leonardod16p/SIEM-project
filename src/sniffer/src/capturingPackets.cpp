#include "../include/packet_handler.h"

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace {

const uint16_t ipv4Type = 0x0800;
const uint16_t ipv6Type = 0x86dd;
const uint16_t arpType = 0x0806;

struct Packet {
    std::string source;
    std::string destination;
    std::string protocol = "Outro";
    int sourcePort = -1;
    int destinationPort = -1;
};

uint16_t read16(const u_char* bytes) {
    return (static_cast<uint16_t>(bytes[0]) << 8) | bytes[1];
}

std::string ipAddress(int family, const u_char* bytes) {
    char address[INET6_ADDRSTRLEN];
    return inet_ntop(family, bytes, address, sizeof(address)) ? address : "";
}

void transport(Packet& packet, uint8_t protocol, const u_char* bytes, size_t size) {
    switch (protocol) {
        case 1: packet.protocol = "ICMP"; break;
        case 2: packet.protocol = "IGMP"; break;
        case 6: packet.protocol = "TCP"; break;
        case 17: packet.protocol = "UDP"; break;
        case 58: packet.protocol = "ICMPv6"; break;
        default: break;
    }

    // A later fragment can identify its protocol, but the ports are in the first one.
    if ((protocol == 6 || protocol == 17) && size >= 4) {
        packet.sourcePort = read16(bytes);
        packet.destinationPort = read16(bytes + 2);
    }
}

Packet decodeIpv4(const u_char* bytes, size_t size) {
    Packet packet;
    packet.protocol = "IPv4";
    if (size < 20 || bytes[0] >> 4 != 4) {
        return packet;
    }
    const size_t headerSize = (bytes[0] & 0x0f) * 4;
    const size_t totalSize = read16(bytes + 2);
    if (headerSize < 20 || headerSize > size || headerSize > totalSize) {
        return packet;
    }
    packet.source = ipAddress(AF_INET, bytes + 12);
    packet.destination = ipAddress(AF_INET, bytes + 16);
    const bool firstFragment = (read16(bytes + 6) & 0x1fff) == 0;
    transport(packet, bytes[9], bytes + headerSize,
              firstFragment ? std::min(size, totalSize) - headerSize : 0);
    return packet;
}

Packet decodeIpv6(const u_char* bytes, size_t size) {
    Packet packet;
    packet.protocol = "IPv6";
    if (size < 40 || bytes[0] >> 4 != 6) {
        return packet;
    }
    packet.source = ipAddress(AF_INET6, bytes + 8);
    packet.destination = ipAddress(AF_INET6, bytes + 24);
    uint8_t next = bytes[6];
    size_t remaining = std::min(size - 40, static_cast<size_t>(read16(bytes + 4)));
    const u_char* header = bytes + 40;
    while (next == 0 || next == 43 || next == 44 || next == 51 || next == 60) {
        if (remaining < 8) {
            return packet;
        }
        size_t extensionSize = (static_cast<size_t>(header[1]) + 1) * 8;
        if (next == 44) {
            extensionSize = 8;
            if ((read16(header + 2) & 0xfff8) != 0) {
                transport(packet, header[0], nullptr, 0);
                return packet;
            }
        } else if (next == 51) {
            extensionSize = (static_cast<size_t>(header[1]) + 2) * 4;
        }
        if (extensionSize > remaining) {
            return packet;
        }
        next = header[0];
        header += extensionSize;
        remaining -= extensionSize;
    }
    transport(packet, next, header, remaining);
    return packet;
}

Packet decode(int linkType, const u_char* bytes, size_t size) {
    size_t offset = 0;
    uint16_t type = 0;
    switch (linkType) {
        case DLT_EN10MB:
            if (size < 14) return {};
            offset = 14;
            type = read16(bytes + 12);
            while (type == 0x8100 || type == 0x88a8) {
                if (size - offset < 4) return {};
                type = read16(bytes + offset + 2);
                offset += 4;
            }
            break;
        case DLT_NULL:
        case DLT_LOOP: {
            // The loopback family occupies four bytes. Its encoding varies by platform.
            offset = 4;
            if (size <= offset) return {};
            const auto version = bytes[offset] >> 4;
            if (version == 4) type = ipv4Type;
            if (version == 6) type = ipv6Type;
            break;
        }
        case DLT_LINUX_SLL:
            if (size < 16) return {};
            offset = 16;
            type = read16(bytes + 14);
            break;
#ifdef DLT_LINUX_SLL2
        case DLT_LINUX_SLL2:
            if (size < 20) return {};
            offset = 20;
            type = read16(bytes);
            break;
#endif
    }
    if (type == ipv4Type) return decodeIpv4(bytes + offset, size - offset);
    if (type == ipv6Type) return decodeIpv6(bytes + offset, size - offset);
    Packet packet;
    if (type == arpType) packet.protocol = "ARP";
    return packet;
}

std::string addressJson(const std::string& address) {
    return address.empty() ? "null" : jsonString(address);
}

std::string portJson(int port) {
    return port < 0 ? "null" : std::to_string(port);
}

}  // namespace

std::string jsonString(const std::string& value) {
    std::ostringstream output;
    output << '"';
    for (unsigned char byte : value) {
        if (byte == '"' || byte == '\\') {
            output << '\\' << static_cast<char>(byte);
        } else if (byte < 32) {
            output << "\\u00" << std::hex << std::setw(2) << std::setfill('0')
                   << static_cast<unsigned>(byte);
        } else {
            output << static_cast<char>(byte);
        }
    }
    output << '"';
    return output.str();
}

bool supportedLinkType(int linkType) {
    switch (linkType) {
        case DLT_EN10MB:
        case DLT_NULL:
        case DLT_LOOP:
        case DLT_LINUX_SLL:
#ifdef DLT_LINUX_SLL2
        case DLT_LINUX_SLL2:
#endif
            return true;
        default:
            return false;
    }
}

void packetHandler(u_char* userData, const pcap_pkthdr* header, const u_char* bytes) {
    const auto& output = *reinterpret_cast<const CaptureOutput*>(userData);
    const Packet packet = decode(output.linkType, bytes, header->caplen);
    if (output.json) {
        const int64_t timestamp = static_cast<int64_t>(header->ts.tv_sec) * 1000000
                                  + header->ts.tv_usec;
        std::ostringstream line;
        line << "{\"timestamp_us\":" << timestamp
             << ",\"source_ip\":" << addressJson(packet.source)
             << ",\"source_port\":" << portJson(packet.sourcePort)
             << ",\"destination_ip\":" << addressJson(packet.destination)
             << ",\"destination_port\":" << portJson(packet.destinationPort)
             << ",\"protocol\":" << jsonString(packet.protocol)
             << ",\"length\":" << header->len << '}';
        std::cout << line.str() << std::endl;
    } else {
        std::cout << packet.protocol << " | "
                  << (packet.source.empty() ? "-" : packet.source) << " -> "
                  << (packet.destination.empty() ? "-" : packet.destination)
                  << " | " << header->len << " bytes" << std::endl;
    }
}
