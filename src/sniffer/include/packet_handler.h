#ifndef PACKET_HANDLER_H
#define PACKET_HANDLER_H

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include <pcap.h>

#include <string>

struct CaptureOutput {
    int linkType;
    bool json;
};

std::string jsonString(const std::string& value);
bool supportedLinkType(int linkType);
void packetHandler(u_char* userData, const pcap_pkthdr* header, const u_char* bytes);

#endif
