<p align="center">
  <img src="assets/banner.svg" alt="Zotz: ouça o eco, reconstrua o dispositivo. Especificação do protocolo, simulador do dispositivo e medida de fidelidade, inferidos do tráfego pcap. Em Rust." width="100%">
</p>

# Zotz

[English](README.md) · **Português (Brasil)**

O Zotz transforma tráfego capturado em um simulador do dispositivo. Você entrega um pcap da conversa entre o dispositivo e o cliente dele. O Zotz infere os tipos de mensagem, os campos e os estados da conversa, serve um simulador que responde no lugar do dispositivo e mede o quanto ele se aproxima da gravação. Também gera dissector para o Wireshark, descrição Kaitai Struct e parser em Rust.

[Site](https://zotz-hades.vercel.app/pt-br/)

> **Estado:** pré-1.0, versão atual 0.5.1. A fidelidade varia com o protocolo: veja os [resultados medidos](#resultados-medidos) antes de depender de um simulador. Os limites conhecidos estão no [CHANGELOG.md](CHANGELOG.md) e os próximos passos em [docs/roadmap.md](docs/roadmap.md).

O projeto se chamava Camazotz até a versão 0.5.0. *Zotz* quer dizer morcego em várias línguas maias, e Camazotz é o deus-morcego do Xibalbá. O morcego entende um espaço que não vê pelo eco que volta; o Zotz faz o mesmo com protocolos.

## Instalação

No Linux, x86_64 ou aarch64, baixe o binário da [última release](https://github.com/The-Hades-Organization/Zotz/releases/latest). Ele é estático: não precisa do Rust nem de uma versão específica da glibc.

```sh
curl -fL --remote-name-all "https://github.com/The-Hades-Organization/Zotz/releases/latest/download/{zotz-x86_64-unknown-linux-musl,SHA256SUMS}" &&
sha256sum --check --ignore-missing SHA256SUMS &&
install -Dm755 zotz-x86_64-unknown-linux-musl ~/.local/bin/zotz
```

Em aarch64, troque `x86_64` por `aarch64`. O `~/.local/bin` precisa estar no `PATH`. Também dá para compilar a partir do repositório com Rust 1.88 ou mais novo. O CI só testa no Linux:

```sh
git clone https://github.com/The-Hades-Organization/Zotz zotz
cd zotz
cargo install --locked --path crates/zotz
```

O binário tem todos os comandos, com estes limites:

| Para fazer isto | Também é preciso |
|---|---|
| Inferir, simular, medir, comparar, revisar, gerar o dissector, a descrição Kaitai, o código do parser e os relatórios | Nada |
| `emit simulator` | O código-fonte dos crates do Zotz, dos quais o crate gerado depende: um clone (`--zotz-path DIR`) ou o repositório numa tag (`--zotz-git https://github.com/The-Hades-Organization/Zotz --zotz-rev v0.5.1`) |
| Compilar o simulador gerado (`emit simulator --build`, `sims build`) | Rust 1.88 ou mais novo e um linker C. O executável que sai não precisa deles nem do código-fonte |
| `capture`, de uma interface de rede | Compilar a partir do repositório com `--features live` e a libpcap. O `relay` funciona no binário |
| A interface gráfica | Compilar a pasta [`gui/`](docs/sims-manager.md#the-desktop-interface), com Rust 1.100 ou mais novo e as bibliotecas de sistema listadas lá |

## Início rápido

Os exemplos usam as capturas do repositório. Clone-o para segui-los, mesmo que tenha instalado o binário:

```sh
git clone --depth 1 --branch v0.5.1 https://github.com/The-Hades-Organization/Zotz zotz
cd zotz
```

Infira o protocolo de uma captura Modbus/TCP do corpus de testes e meça o simulador contra ela:

```sh
zotz infer corpus/modbus/capture.pcap -o spec.json
zotz fidelity --spec spec.json corpus/modbus/capture.pcap
```

```
| Level | Check | Passed | Share |
|---|---|---|---|
| N0 | response identical to the recorded one | 145/147 | 98.6% |
| N1 | response equivalent field by field (dynamic fields checked by their rule) | 145/147 | 98.6% |
| N2 | request accepted by the state machine | 150/150 | 100.0% |
| N3 | read returns what was written | 12/12 | 100.0% |
| N4 | spontaneous messages at the recorded rhythm | 0/5 | 0.0% |
```

Sirva o simulador:

```sh
zotz simulate --spec spec.json --recording corpus/modbus/capture.pcap --listen 127.0.0.1:5020
```

Em outro terminal, leia sete registradores de entrada com o id de transação `0x0063`:

```sh
python3 -c '
import socket
s = socket.create_connection(("127.0.0.1", 5020))
s.sendall(bytes.fromhex("0063 0000 0006 03 04 0085 0007"))
print(s.recv(256).hex(" "))'
```

```
00 63 00 00 00 11 03 04 0e 47 1c 5e 58 66 07 96 79 ee 1a be d6 e3 c9
```

Os registradores são os gravados, e o id de transação é o que acabou de ser enviado.

As outras saídas vêm da mesma especificação:

```sh
zotz emit dissector --spec spec.json --capture corpus/modbus/capture.pcap -o modbus.lua
zotz emit simulator --spec spec.json --recording corpus/modbus/capture.pcap -o device-sim --zotz-path "$PWD" --build
```

O segundo comando compila o simulador, então precisa do Rust. Ele deixa um executável independente em `device-sim/bin/device-simulator`.

## O que sai

| Saída | Comando |
|---|---|
| Especificação em JSON: tipos de mensagem, campos e estados, cada inferência com a sua confiança | `infer` |
| Simulador em execução, de um dispositivo ou de milhares | `simulate` |
| Simulador como crate Rust e executável, com ganchos para o comportamento próprio | [`emit simulator`](docs/emit-simulator.md) |
| Relatório de fidelidade por nível | [`fidelity`](docs/fidelity.md) |
| Dissector do Wireshark em Lua | [`emit dissector`](docs/dissector.md) |
| Descrição Kaitai Struct, parser Rust com `nom`, gramática de fuzzing | [`emit kaitai`, `emit nom`, `emit fuzz`](docs/emit.md) |
| Relatório em Markdown e diagrama de estados | `emit report`, `emit diagram` |
| Diferenças entre duas versões de um protocolo | `compare` |

[docs/cli.md](docs/cli.md) tem um exemplo de cada comando.

## Como funciona

1. **Captura.** Lê `pcap`/`pcapng` ou grava uma conversa ao vivo com o `relay`, um proxy TCP ou UDP entre o cliente e o dispositivo que sabe a direção de cada mensagem.
2. **Inferência.** Acha as fronteiras das mensagens, agrupa por tipo, divide em campos e classifica cada campo (constante, tamanho, contador, enumeração, string, checksum, timestamp, ID de sessão, eco). Toda inferência tem nota de confiança.
3. **Simulação.** Serve a especificação como um dispositivo falso, ou como um cliente falso quando é o dispositivo que disca. `emit simulator` é a saída principal: gera um crate Rust e, com `--build`, um executável pronto com as mesmas opções do `simulate` ([docs/emit-simulator.md](docs/emit-simulator.md)).
4. **Medição.** Envia a mesma sequência ao alvo real e ao simulador e compara, nível a nível.

## Níveis de fidelidade

| Nível | O simulador consegue |
|---|---|
| **N0 Replay** | Repetir respostas gravadas para pedidos idênticos |
| **N1 Campos dinâmicos** | Recalcular contadores, tamanhos, CRCs, timestamps e IDs de sessão ecoados |
| **N2 Estados da conversa** | Seguir handshake, autenticação, keepalive e reconexão na ordem certa |
| **N3 Dados com estado** | Guardar o que foi escrito e devolver nas leituras seguintes |
| **N4 Tempo e eventos espontâneos** | Respeitar intervalos e timeouts e enviar mensagens sem ser perguntado |
| **N5 Comportamento** | Reagir como o original a entradas novas, por ganchos que um humano completa |

A primeira meta é o N4 contra um simulador de referência. O N5 sempre depende de um humano. Detalhes em [docs/fidelity.md](docs/fidelity.md).

## Resultados medidos

Parcela das trocas que passa em cada nível, em parte do [corpus de testes](corpus/README.md):

| Corpus | Protocolo | N1 | N2 | N3 | N4 |
|---|---|---|---|---|---|
| `dns` | DNS sobre UDP | 100,0% | 100,0% | - | - |
| `modbus` | Modbus/TCP | 98,6% | 100,0% | 100,0% | 0,0% |
| `mqtt` | MQTT 3.1.1 | 98,1% | 90,5% | - | 0,0% |
| `textrpc-real` | Texto com cabeçalhos irregulares, uma sessão | 100,0% | 22,2% | - | - |
| `twover` (v1) | Binário com prefixo de tamanho | 66,8% | 100,0% | 100,0% | - |
| `tlsrpc` | Linhas de texto em TLS, com o key log | 66,7% | 100,0% | - | - |
| `statusbyte` | Binário delimitado por bytes de status | 47,2% | 100,0% | - | 0,0% |
| `bannerbin` | Binário, sem prefixo de tamanho, o dispositivo fala primeiro | 22,6% | 0,0% | 38,3% | 58,3% |
| `mixseg` | Binário, pedido e resposta não pareados pela inferência | - | 0,7% | - | 95,3% |

`-` quer dizer que o nível não se aplica ou não pôde ser medido. Das 31 pastas do corpus, 21 medem 100% em N1. A [tabela completa](docs/fidelity.md#measured-on-the-corpus) traz todas, com as contagens e os comandos.

Os números vêm de `zotz infer` seguido de `zotz fidelity` sobre a mesma captura, na versão 0.5.0. Eles dizem o quanto o simulador reproduz o que foi gravado, não como responde a pedidos que nunca foram capturados. A maior parte do corpus é sintética, feita para este projeto.

## Quando usar

Serve quando é preciso testar ou integrar software com um dispositivo que você não tem à mão, quando um teste de carga precisa de muitas cópias de um dispositivo, ou para um primeiro dissector ou parser de um protocolo sem documentação.

Não serve quando o tráfego é cifrado e você não tem a chave, quando o protocolo já tem um bom simulador, ou quando o simulador precisa reproduzir uma lógica que nunca aparece na captura. Essa parte você escreve nos [ganchos](docs/hooks.md).

## Ferramentas próximas

| Ferramenta | O que faz | Diferença |
|---|---|---|
| [Netzob](https://github.com/netzob/netzob) | Infere formatos de mensagem e máquinas de estados, gera tráfego como cliente ou servidor e faz fuzzing | Biblioteca Python, usada por scripts. Também faz inferência ativa, que o Zotz não faz. Último commit em janeiro de 2023 |
| [Pulsar](https://github.com/hgascon/pulsar) | Aprende um modelo do protocolo a partir de pcap, simula e faz fuzzing | O foco é fuzzing com estado. Último commit em junho de 2022 |
| [tcpreplay](https://github.com/appneta/tcpreplay) | Manda de volta à rede os pacotes de um pcap | Repete pacotes; não infere o protocolo para responder a um pedido novo |

O Zotz mede o próprio simulador contra a gravação, nível por nível, e o entrega como executável. [docs/literature.md](docs/literature.md) traz a pesquisa por trás dele e outras ferramentas.

## Frotas de simuladores e MCP

O `zotz sims` gerencia uma pasta de simuladores gerados: compila versões, roda frotas em segundo plano e guarda configurações ([docs/sims-manager.md](docs/sims-manager.md)). Há uma interface gráfica em `gui/`, e o `zotz sims mcp` oferece as mesmas operações a um assistente por MCP ([docs/sims-mcp.md](docs/sims-mcp.md)). O servidor MCP gerencia simuladores; ele não infere protocolos.

## Crates

| Crate | Papel |
|---|---|
| `zotz-capture` | pcap, remontagem de fluxos, `relay` |
| `zotz-infer` | delimitação, tipos, campos, detectores, estados |
| `zotz-spec` | modelo da especificação e serialização |
| `zotz-sim` | simulador genérico e `diff` |
| `zotz-emit` | relatório, dissector, crate do simulador gerado |
| `zotz-review` | especificação sobre uma captura, e a revisão manual dela |
| `zotz-sims` | gerenciador dos simuladores gerados, servidor MCP |
| `zotz` | linha de comando e interface de terminal |

Ver [docs/architecture.md](docs/architecture.md).

## Limites

- Tráfego cifrado sem a chave é detectado e avisado, não analisado.
- A lógica interna do dispositivo (N5) e o que nunca apareceu numa captura não são inferidos.
- Os modos ativos (sondagem, mutação) servem só para validar e só rodam com flag explícita contra um alvo declarado.

## Uso responsável

Capture só o tráfego que você tem autorização para capturar. Em dispositivos de produção, só de forma passiva; `relay` e modos ativos ficam para equipamento de bancada ou de homologação. Um simulador nunca pode se apresentar com a identidade (serial, MAC) de um dispositivo real em produção. Ver [SECURITY.md](SECURITY.md).

## Desenvolvimento

Rust 1.88 ou mais novo. Os comandos do CI estão no [CONTRIBUTING.md](CONTRIBUTING.md). Os alvos de teste ficam fora do repositório ([docs/targets.md](docs/targets.md)).

## Documentação

Em inglês:

- [docs/cli.md](docs/cli.md): todos os comandos, com exemplos e códigos de saída.
- [docs/roadmap.md](docs/roadmap.md): funcionalidades por versão.
- [docs/fidelity.md](docs/fidelity.md): níveis de fidelidade e como são medidos.
- [docs/architecture.md](docs/architecture.md): etapas e crates.
- [docs/sims-manager.md](docs/sims-manager.md) e [docs/sims-mcp.md](docs/sims-mcp.md): o gerenciador de simuladores.
- [docs/sanitizing.md](docs/sanitizing.md): como mascarar valores sensíveis em capturas e especificações.
- [docs/targets.md](docs/targets.md): alvos de teste, manifesto e rotina de validação.
- [docs/decisions.md](docs/decisions.md): decisões tomadas e questões em aberto.
- [docs/literature.md](docs/literature.md): pesquisa e ferramentas relacionadas.

## Licença

MIT. Ver [LICENSE](LICENSE).

## Aviso de responsabilidade

O Zotz observa, retransmite, reproduz e imita tráfego de rede. Use-o só em equipamentos, redes e tráfego que sejam seus ou com os quais você tenha autorização expressa para trabalhar. Capturar ou interceptar comunicações, acessar dispositivos ou rodar os modos ativos sem essa autorização pode ser crime onde você está e pode violar contratos, licenças ou termos de uso.

Não use o Zotz nem os simuladores que ele gera para:

- acessar, controlar ou perturbar sistemas que você não tem autorização para usar;
- contornar autenticação, criptografia, licenciamento ou outras proteções;
- apresentar um simulador a um sistema de produção como se fosse um dispositivo real, ou com a identidade (serial, MAC, credenciais) de um;
- publicar capturas, especificações ou relatórios com credenciais, identidades ou dados de terceiros sem o consentimento deles.

A responsabilidade pelo uso do Zotz e pelo cumprimento das leis, contratos e políticas que se aplicam a você é só sua. O software é fornecido "no estado em que se encontra", sem garantia de qualquer tipo; os autores e colaboradores não respondem por danos, perdas ou consequências legais do seu uso, correto ou indevido (ver [LICENSE](LICENSE)). O Zotz não tem vínculo com nenhum fabricante de dispositivo ou dono de protocolo, nem é endossado ou patrocinado por eles.
