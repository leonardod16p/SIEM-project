#include "../include/packet_handler.h"

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <utility>
#include <vector>

namespace {

const uint16_t ipv4Type = 0x0800;
const uint16_t ipv6Type = 0x86dd;
const uint16_t arpType = 0x0806;

struct Layer {
    std::string name;
    std::vector<std::pair<std::string, std::string>> fields;
};

struct Packet {
    std::string source;
    std::string destination;
    std::string protocol = "Outro";
    int sourcePort = -1;
    int destinationPort = -1;
    std::vector<Layer> layers;
};

uint16_t read16(const u_char* bytes) {
    return (static_cast<uint16_t>(bytes[0]) << 8) | bytes[1];
}

uint32_t read32(const u_char* bytes) {
    return (static_cast<uint32_t>(read16(bytes)) << 16) | read16(bytes + 2);
}

std::string hexValue(uint16_t value) {
    std::ostringstream text;
    text << "0x" << std::hex << std::uppercase << std::setw(4) << std::setfill('0') << value;
    return text.str();
}

std::string macAddress(const u_char* bytes) {
    std::ostringstream text;
    text << std::hex << std::setfill('0');
    for (size_t index = 0; index < 6; ++index) {
        if (index) text << ':';
        text << std::setw(2) << static_cast<unsigned>(bytes[index]);
    }
    return text.str();
}

std::string tcpFlags(uint8_t flags) {
    const char* names[] = {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"};
    std::string result;
    for (size_t index = 0; index < 8; ++index) {
        if (flags & (1u << index)) {
            if (!result.empty()) result += ", ";
            result += names[index];
        }
    }
    return result.empty() ? "Nenhuma" : result;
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
        default: return;
    }

    // A later fragment can identify its protocol, but the ports are in the first one.
    if ((protocol == 6 || protocol == 17) && size >= 4) {
        packet.sourcePort = read16(bytes);
        packet.destinationPort = read16(bytes + 2);
    }
    if (size == 0) return;
    Layer layer{packet.protocol, {}};
    if (packet.sourcePort >= 0) {
        layer.fields.emplace_back("Porta de origem", std::to_string(packet.sourcePort));
        layer.fields.emplace_back("Porta de destino", std::to_string(packet.destinationPort));
    }
    if (protocol == 6 && size >= 20) {
        layer.fields.emplace_back("Sequência", std::to_string(read32(bytes + 4)));
        layer.fields.emplace_back("Confirmação", std::to_string(read32(bytes + 8)));
        layer.fields.emplace_back("Cabeçalho (bytes)", std::to_string((bytes[12] >> 4) * 4));
        layer.fields.emplace_back("Flags", tcpFlags(bytes[13]));
        layer.fields.emplace_back("Janela", std::to_string(read16(bytes + 14)));
    } else if (protocol == 17 && size >= 8) {
        layer.fields.emplace_back("Comprimento UDP (bytes)", std::to_string(read16(bytes + 4)));
    } else if ((protocol == 1 || protocol == 58 || protocol == 2) && size >= 2) {
        layer.fields.emplace_back("Tipo", std::to_string(bytes[0]));
        if (protocol != 2) layer.fields.emplace_back("Código", std::to_string(bytes[1]));
    }
    if (!layer.fields.empty()) packet.layers.push_back(std::move(layer));
}

void decodeIpv4(Packet& packet, const u_char* bytes, size_t size) {
    packet.protocol = "IPv4";
    if (size < 20 || bytes[0] >> 4 != 4) {
        return;
    }
    const size_t headerSize = (bytes[0] & 0x0f) * 4;
    const size_t totalSize = read16(bytes + 2);
    if (headerSize < 20 || headerSize > size || headerSize > totalSize) {
        return;
    }
    packet.source = ipAddress(AF_INET, bytes + 12);
    packet.destination = ipAddress(AF_INET, bytes + 16);
    const auto fragmentation = read16(bytes + 6);
    const auto fragmentOffset = (fragmentation & 0x1fff) * 8;
    packet.layers.push_back({"IPv4", {
        {"IP de origem", packet.source},
        {"IP de destino", packet.destination},
        {"TTL", std::to_string(bytes[8])},
        {"Protocolo IP", std::to_string(bytes[9])},
        {"Cabeçalho (bytes)", std::to_string(headerSize)},
        {"Comprimento total (bytes)", std::to_string(totalSize)},
        {"Identificação", hexValue(read16(bytes + 4))},
        {"Deslocamento do fragmento (bytes)", std::to_string(fragmentOffset)},
        {"Mais fragmentos", fragmentation & 0x2000 ? "Sim" : "Não"},
    }});
    transport(packet, bytes[9], bytes + headerSize,
              fragmentOffset == 0 ? std::min(size, totalSize) - headerSize : 0);
}

void decodeIpv6(Packet& packet, const u_char* bytes, size_t size) {
    packet.protocol = "IPv6";
    if (size < 40 || bytes[0] >> 4 != 6) {
        return;
    }
    packet.source = ipAddress(AF_INET6, bytes + 8);
    packet.destination = ipAddress(AF_INET6, bytes + 24);
    packet.layers.push_back({"IPv6", {
        {"IP de origem", packet.source},
        {"IP de destino", packet.destination},
        {"Limite de saltos", std::to_string(bytes[7])},
        {"Próximo cabeçalho", std::to_string(bytes[6])},
        {"Comprimento após o cabeçalho (bytes)", std::to_string(read16(bytes + 4))},
    }});
    uint8_t next = bytes[6];
    size_t remaining = std::min(size - 40, static_cast<size_t>(read16(bytes + 4)));
    const u_char* header = bytes + 40;
    while (next == 0 || next == 43 || next == 44 || next == 51 || next == 60) {
        if (remaining < 8) {
            return;
        }
        size_t extensionSize = (static_cast<size_t>(header[1]) + 1) * 8;
        if (next == 44) {
            extensionSize = 8;
            if ((read16(header + 2) & 0xfff8) != 0) {
                transport(packet, header[0], nullptr, 0);
                return;
            }
        } else if (next == 51) {
            extensionSize = (static_cast<size_t>(header[1]) + 2) * 4;
        }
        if (extensionSize > remaining) {
            return;
        }
        packet.layers.push_back({"Extensão IPv6", {
            {"Tipo", std::to_string(next)},
            {"Próximo cabeçalho", std::to_string(header[0])},
            {"Comprimento (bytes)", std::to_string(extensionSize)},
        }});
        next = header[0];
        header += extensionSize;
        remaining -= extensionSize;
    }
    transport(packet, next, header, remaining);
}

Packet decode(int linkType, const u_char* bytes, size_t size) {
    Packet packet;
    size_t offset = 0;
    uint16_t type = 0;
    switch (linkType) {
        case DLT_EN10MB:
            if (size < 14) return {};
            offset = 14;
            type = read16(bytes + 12);
            packet.layers.push_back({"Ethernet", {
                {"MAC de origem", macAddress(bytes + 6)},
                {"MAC de destino", macAddress(bytes)},
                {"EtherType", hexValue(type)},
            }});
            while (type == 0x8100 || type == 0x88a8) {
                if (size - offset < 4) return packet;
                type = read16(bytes + offset + 2);
                packet.layers.push_back({"VLAN", {
                    {"ID", std::to_string(read16(bytes + offset) & 0x0fff)},
                    {"EtherType encapsulado", hexValue(type)},
                }});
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
            packet.layers.push_back({"Loopback", {{"Cabeçalho (bytes)", "4"}}});
            break;
        }
        case DLT_LINUX_SLL:
            if (size < 16) return {};
            offset = 16;
            type = read16(bytes + 14);
            packet.layers.push_back({"Linux cooked capture", {{"Protocolo", hexValue(type)}}});
            break;
#ifdef DLT_LINUX_SLL2
        case DLT_LINUX_SLL2:
            if (size < 20) return {};
            offset = 20;
            type = read16(bytes);
            packet.layers.push_back({"Linux cooked capture v2", {{"Protocolo", hexValue(type)}}});
            break;
#endif
    }
    if (type == ipv4Type) decodeIpv4(packet, bytes + offset, size - offset);
    if (type == ipv6Type) decodeIpv6(packet, bytes + offset, size - offset);
    if (type == arpType) {
        packet.protocol = "ARP";
        if (size - offset >= 8) {
            const u_char* arp = bytes + offset;
            packet.layers.push_back({"ARP", {
                {"Tipo de hardware", std::to_string(read16(arp))},
                {"Tipo de protocolo", hexValue(read16(arp + 2))},
                {"Operação", std::to_string(read16(arp + 6))},
            }});
        }
    }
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
             << ",\"length\":" << header->len
             << ",\"details\":{\"captured_length\":" << header->caplen << ",\"layers\":[";
        bool firstLayer = true;
        for (const auto& layer : packet.layers) {
            if (!firstLayer) line << ',';
            firstLayer = false;
            line << "{\"name\":" << jsonString(layer.name) << ",\"fields\":[";
            bool firstField = true;
            for (const auto& field : layer.fields) {
                if (!firstField) line << ',';
                firstField = false;
                line << '[' << jsonString(field.first) << ',' << jsonString(field.second) << ']';
            }
            line << "]}";
        }
        line << "]}}";
        std::cout << line.str() << std::endl;
    } else {
        std::cout << packet.protocol << " | "
                  << (packet.source.empty() ? "-" : packet.source) << " -> "
                  << (packet.destination.empty() ? "-" : packet.destination)
                  << " | " << header->len << " bytes" << std::endl;
    }
}
