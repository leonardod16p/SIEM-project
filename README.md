# SIEM Project

Coletor local de tráfego para Windows e Linux, com coleta de eventos e atividade de processos no Windows. A interface web permite iniciar coletas, filtrar os registros e abrir os detalhes de um pacote ou evento.

## Arquitetura

O [mapa de telemetria](docs/mapa-telemetria.md) relaciona ações no computador e na rede com as fontes que deixam evidências e a cobertura atual do coletor.

```mermaid
flowchart LR
    Network["Interface de rede"] --> Sensor["Sniffer em C++"]
    Sensor -->|"JSON pela saída padrão"| Collector["Serviço local em Python"]
    Windows["Windows Event Log"] -->|"Eventos dos canais selecionados"| Reader["Leitor de eventos em Python"]
    Reader -->|"Campos normalizados"| Collector
    Processes["Lista de processos do Windows"] -->|"Início e encerramento observados"| Collector
    Collector -->|"Grava e consulta"| DB[("SQLite")]
    Browser["Interface web no navegador"] <-->|"Controles e consultas por HTTP"| Collector
```

### Como os dados passam pelo sistema

1. **Rede.** Ao iniciar a captura na interface web, o serviço Python abre o sniffer como um processo separado. O sniffer lê a interface de rede, decodifica os cabeçalhos disponíveis e escreve um objeto JSON por pacote. O Python lê cada linha e grava os metadados e os detalhes de cada camada. [Código do sensor](src/sniffer) · [Controle da captura](src/collector/capture.py)
2. **Sistema.** O serviço abre uma assinatura local do Windows Event Log nos canais selecionados. O leitor recebe os novos eventos, transforma o XML do Windows em campos como horário, canal, provedor, ID e nível, e grava os dados específicos e a mensagem quando disponível. Com **Processos** selecionado, o serviço também observa entradas e saídas na lista de processos do Windows. A captura de rede e a coleta do sistema podem rodar em paralelo. [Leitor do Windows](src/collector/windows_events.py) · [Monitor de processos](src/collector/windows_processes.py) · [Controle da coleta](src/collector/system_logs.py)
3. **Consulta.** O navegador usa a API HTTP local para iniciar e parar as sessões, listar os registros salvos e buscar os detalhes do registro selecionado. Cada linha da tabela é um resumo. Ao selecionar um pacote, você pode expandir os cabeçalhos por camada. Ao selecionar um evento, a interface mostra as informações do Windows em seções. [API HTTP](src/collector/__main__.py) · [Interface web](src/collector/web)

### O que fica no SQLite

O arquivo `data/capture.sqlite3` fica na pasta do projeto. A tabela `sessions` guarda a fonte, a interface ou os canais escolhidos, o horário e o estado de cada sessão. As tabelas `packets` e `system_events` guardam os registros associados à sessão. O JSON do sniffer é o formato de transporte. O SQLite mantém o histórico que a interface consulta depois que a coleta termina. [Código do armazenamento](src/collector/store.py)

### Linha do tempo

A [Linha do tempo](http://127.0.0.1:8765/timeline) combina as tabelas existentes em uma consulta ordenada. Cada registro traz o tipo, a fonte, o horário em microssegundos UTC, a sessão e a referência ao registro original. Os campos específicos, como endereços de rede, executável ou ID do evento do Windows, continuam disponíveis nos detalhes.

O campo `time_basis` indica se o horário veio do pacote capturado, da leitura em que o monitor observou um processo ou do evento publicado pelo Windows. O navegador converte esses horários para o horário local. Os filtros de período, tipo e busca atuam sobre o histórico das sessões armazenadas. [Consulta da linha do tempo](src/collector/timeline.py)

### Investigar um IP

Na **Linha do tempo**, preencha **IP em foco** ou clique em um endereço na tabela. O filtro compara o IP completo com a origem e o destino de cada pacote. O resumo mostra a atividade no período selecionado, separa saída, entrada e pacotes com o mesmo IP nas duas pontas, e lista até 20 grupos pelo outro IP. O total de pacotes e bytes inclui todos os registros do filtro. Clique em **Sessão** para abrir o pacote original.

Essa é uma forma de investigação usada em SIEMs. Você parte de um endereço, agrupa a atividade que compartilha esse endereço e abre os registros que sustentam a contagem. [Agrupamento no Security Onion](https://docs.securityonion.net/en/3/main/dashboards/)

Para reproduzir o exemplo, inicie uma captura em uma interface **Loopback** na aba **Rede**. Na pasta do projeto, rode o simulador e, na Linha do tempo, filtre por `127.0.0.2`.

```powershell
python tools/demo_loopback.py
```

O script troca mensagens TCP e UDP entre endereços locais. O IP `127.0.0.2` conversa com `127.0.0.1` e `127.0.0.3`. O script também gera pacotes com o mesmo IP nas duas pontas e uma troca entre os dois outros IPs para conferir o filtro.

## Executar no Windows

Use Python 3.10 ou superior, MSYS2 UCRT64 (GCC), o driver Npcap e seu SDK. Na pasta do projeto, execute o comando abaixo. [Npcap e SDK](https://npcap.com/#download)

```powershell
.\start.ps1
```

O script compila o sniffer e abre a interface em [127.0.0.1:8765](http://127.0.0.1:8765). Ele usa as ferramentas em `%LOCALAPPDATA%\SIEM-Project-GPT\toolchain`, com as subpastas `msys64` e `npcap-sdk-1.17` extraídas dos respectivos pacotes. Passe `-Toolchain CAMINHO` se as ferramentas estiverem em outra pasta.

## Executar no Linux

Instale Python 3.10 ou superior, g++, Make e os cabeçalhos da libpcap para executar o coletor de rede.

```sh
make -C src/sniffer
python3 -m src.collector --open
```

O processo do sniffer precisa de permissão de captura na interface escolhida. Para consultar o histórico pelo navegador, mantenha o serviço Python em execução.

## Usar a interface

Em **Rede**, escolha uma interface e clique em **Iniciar captura**. Para um teste local, selecione o loopback e gere tráfego para `127.0.0.1` ou `::1`. Filtre por IP ou protocolo e selecione uma linha para expandir o quadro e os cabeçalhos, como Ethernet, IPv4, IPv6, TCP e UDP, conforme o pacote.

Em **Sistema**, escolha as fontes e clique em **Iniciar coleta**. As opções padrão são `System` e `Application`. **Plug and Play** registra configuração e início de dispositivos. **Windows Update** inclui o canal operacional e os registros do provedor de atualizações em `System`, como instalações e falhas. **Microsoft Defender** inclui varreduras, detecções e alterações de proteção. Filtre pela origem, ID, fonte ou nível e selecione um evento para abrir os detalhes.

Em **Estado atual do Defender**, use **Consultar proteção** para ler o estado do antivírus e da proteção em tempo real no Windows. O resultado é uma consulta pontual com horário. Na coleta, os eventos 5000 e 5001 mostram que a proteção em tempo real foi ativada ou desativada naquele momento. O evento 5007 indica uma alteração de configuração. [Eventos do Defender](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)

Marque **Processos** antes de iniciar uma sessão para acompanhar o início e o encerramento de executáveis. Depois de iniciar, abra o VS Code e filtre por `Code.exe`. Os registros mostram a hora observada, o executável, o PID e o PID do processo pai. O coletor usa a primeira lista de processos como referência e lê a lista novamente a cada meio segundo, aproximadamente. Processos que começam e terminam entre duas leituras podem passar despercebidos.

Use a barra lateral para acessar as sessões anteriores de cada fonte. A interface é servida em `127.0.0.1` e o sniffer exclui as conexões HTTP do próprio coletor.

O sniffer também pode ser aberto diretamente no terminal. A opção `--list-interfaces` mostra a lista em JSON e `--capture INTERFACE` envia os registros de uma captura para a saída padrão.

## Testes

Os testes automatizados cobrem a normalização dos eventos do Windows, o início e o encerramento de processos, a leitura de sessões anteriores, a paginação da linha do tempo e o agrupamento por IP.

```sh
python -m unittest discover -s tests -v
```
