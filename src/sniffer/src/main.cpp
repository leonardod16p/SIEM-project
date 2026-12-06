#include "../include/packet_handler.h"

#include <cstdlib>
#include <iostream>
#include <memory>
#include <vector>

namespace {

struct Device {
    std::string name;
    std::string description;
};

bool listDevices(std::vector<Device>& devices) {
    char error[PCAP_ERRBUF_SIZE];
    pcap_if_t* list = nullptr;
    if (pcap_findalldevs(&list, error) == PCAP_ERROR) {
        std::cerr << "Erro ao listar interfaces: " << error << '\n';
        return false;
    }
    std::unique_ptr<pcap_if_t, decltype(&pcap_freealldevs)> owned(list, pcap_freealldevs);
    for (auto* device = list; device; device = device->next) {
        devices.push_back({device->name, device->description ? device->description : ""});
    }
    return true;
}

void printDevicesJson(const std::vector<Device>& devices) {
    std::cout << '[';
    for (size_t index = 0; index < devices.size(); ++index) {
        if (index) std::cout << ',';
        const auto& device = devices[index];
        std::cout << "{\"name\":" << jsonString(device.name)
                  << ",\"description\":" << jsonString(device.description) << '}';
    }
    std::cout << "]\n";
}

bool excludeCollectorTraffic(pcap_t* handle, long port) {
    const auto filter = "not (tcp and host 127.0.0.1 and port " + std::to_string(port) + ")";
    bpf_program program;
    if (pcap_compile(handle, &program, filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) == PCAP_ERROR) {
        return false;
    }
    const int result = pcap_setfilter(handle, &program);
    pcap_freecode(&program);
    return result == 0;
}

int capture(const std::string& device, bool json, long collectorPort = 0) {
    char error[PCAP_ERRBUF_SIZE];
    std::unique_ptr<pcap_t, decltype(&pcap_close)> handle(
        pcap_open_live(device.c_str(), 512, 0, 250, error), pcap_close);
    if (!handle) {
        std::cerr << "Erro ao abrir a interface: " << error << '\n';
        return 1;
    }
    CaptureOutput output{pcap_datalink(handle.get()), json};
    if (!supportedLinkType(output.linkType)) {
        std::cerr << "Tipo de interface ainda sem suporte: " << output.linkType << '\n';
        return 1;
    }
    if (collectorPort && !excludeCollectorTraffic(handle.get(), collectorPort)) {
        std::cerr << "Erro ao configurar o filtro de captura: " << pcap_geterr(handle.get()) << '\n';
        return 1;
    }
    if (json) {
        std::cout << "{\"ready\":true}" << std::endl;
    } else {
        std::cout << "Capturando pacotes em " << device << "..." << std::endl;
    }
    if (pcap_loop(handle.get(), -1, packetHandler, reinterpret_cast<u_char*>(&output))
        == PCAP_ERROR) {
        std::cerr << "Erro durante a captura: " << pcap_geterr(handle.get()) << '\n';
        return 1;
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
#ifdef PCAP_CHAR_ENC_UTF_8
    char error[PCAP_ERRBUF_SIZE];
    if (pcap_init(PCAP_CHAR_ENC_UTF_8, error) == PCAP_ERROR) {
        std::cerr << "Erro ao iniciar a biblioteca de captura: " << error << '\n';
        return 1;
    }
#endif
    if (argc == 3 && std::string(argv[1]) == "--capture") {
        return capture(argv[2], true);
    }
    if (argc == 5 && std::string(argv[1]) == "--capture"
        && std::string(argv[3]) == "--exclude-collector-port") {
        char* end = nullptr;
        const long port = std::strtol(argv[4], &end, 10);
        if (*end || port < 1 || port > 65535) {
            std::cerr << "Porta do coletor inválida.\n";
            return 2;
        }
        return capture(argv[2], true, port);
    }
    if (argc != 1 && !(argc == 2 && std::string(argv[1]) == "--list-interfaces")) {
        std::cerr << "Uso: capture_packets [--list-interfaces | --capture INTERFACE]\n";
        return 2;
    }
    std::vector<Device> devices;
    if (!listDevices(devices)) return 1;
    if (argc == 2) {
        printDevicesJson(devices);
        return 0;
    }
    if (devices.empty()) {
        std::cerr << "Nenhuma interface de captura encontrada.\n";
        return 1;
    }
    std::cout << "Dispositivos disponíveis:\n";
    for (size_t index = 0; index < devices.size(); ++index) {
        const auto& device = devices[index];
        std::cout << index + 1 << ": " << device.name;
        if (!device.description.empty()) std::cout << " (" << device.description << ')';
        std::cout << '\n';
    }
    std::cout << "Selecione um dispositivo pelo número: ";
    size_t selected = 0;
    if (!(std::cin >> selected) || selected < 1 || selected > devices.size()) {
        std::cerr << "Interface inválida.\n";
        return 1;
    }
    return capture(devices[selected - 1].name, false);
}
