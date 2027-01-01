import socket


PAYLOAD = b"SIEM Project: demonstracao local\n"
FOCUS = "127.0.0.2"


def udp_exchange(source, destination):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM
    ) as receiver:
        sender.settimeout(3)
        receiver.settimeout(3)
        sender.bind((source, 0))
        receiver.bind((destination, 0))
        sender.sendto(PAYLOAD, receiver.getsockname())
        received, peer = receiver.recvfrom(1024)
        receiver.sendto(received, peer)
        if sender.recvfrom(1024)[0] != PAYLOAD:
            raise RuntimeError("A resposta UDP não corresponde à mensagem enviada.")


def tcp_exchange(source, destination):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener, socket.socket(
        socket.AF_INET, socket.SOCK_STREAM
    ) as client:
        listener.settimeout(3)
        client.settimeout(3)
        listener.bind((destination, 0))
        listener.listen()
        client.bind((source, 0))
        client.connect(listener.getsockname())
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(3)
            with connection.makefile("rb") as server_stream, client.makefile("rb") as client_stream:
                client.sendall(PAYLOAD)
                connection.sendall(server_stream.read(len(PAYLOAD)))
                if client_stream.read(len(PAYLOAD)) != PAYLOAD:
                    raise RuntimeError("A resposta TCP não corresponde à mensagem enviada.")


def main():
    udp_exchange(FOCUS, "127.0.0.1")
    tcp_exchange(FOCUS, "127.0.0.3")
    udp_exchange(FOCUS, FOCUS)
    udp_exchange("127.0.0.1", "127.0.0.3")
    print(f"Trocas TCP e UDP concluídas no loopback. Use {FOCUS} em IP em foco.")


if __name__ == "__main__":
    main()
