# SIEM Project

Coletor local de tráfego para Windows e Linux. O sniffer em C++ envia metadados em JSON para um serviço Python. O serviço grava uma sessão no SQLite e oferece uma interface web para acompanhar a captura e consultar os pacotes.

## Executar no Windows

Com Python 3.10 ou superior, MSYS2 UCRT64 (GCC) e o driver [Npcap](https://npcap.com/), execute na pasta do projeto:

```powershell
.\start.ps1
```

O script compila o sniffer e abre a interface em [127.0.0.1:8765](http://127.0.0.1:8765). Ele usa as ferramentas em `%LOCALAPPDATA%\SIEM-Project-GPT\toolchain`, com as subpastas `msys64` e `npcap-sdk-1.17` extraídas dos respectivos pacotes. Passe `-Toolchain CAMINHO` se as ferramentas estiverem em outra pasta.

## Executar no Linux

Com Python 3.10 ou superior, g++, Make e os cabeçalhos da libpcap instalados, rode:

```sh
make -C src/sniffer
python3 -m src.collector --open
```

O processo do sniffer precisa de permissão de captura na interface escolhida. Para consultar as sessões gravadas, basta ter acesso ao arquivo de dados.

## Usar a interface

Escolha uma interface e clique em **Iniciar captura**. Para um teste local, selecione o loopback e gere tráfego para `127.0.0.1` ou `::1`. Os filtros por IP e protocolo atuam sobre a sessão selecionada. Clique em **Parar captura** para encerrar e use a barra lateral para voltar a uma sessão anterior.

As sessões e os metadados ficam em `data/capture.sqlite3`. Cada registro representa um pacote observado. O arquivo contém horários, endereços, portas disponíveis, protocolos e tamanhos. A interface é servida somente no endereço local e o sniffer exclui as conexões HTTP do próprio coletor.

O sniffer também pode ser aberto diretamente no terminal. A opção `--list-interfaces` mostra a lista em JSON e `--capture INTERFACE` envia os registros de uma captura para a saída padrão.
