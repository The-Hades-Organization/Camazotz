<p align="center">
  <img src="assets/banner.svg" alt="Camazotz: ouça o eco, reconstrua o dispositivo. Especificação do protocolo, simulador do dispositivo e medida de fidelidade, inferidos do tráfego pcap. Em Rust." width="100%">
</p>

# Camazotz

[English](README.md) · **Português (Brasil)**

Engenharia reversa de protocolos a partir do tráfego, e simuladores de dispositivos gerados a partir do resultado.

O Camazotz recebe o tráfego entre um dispositivo e o cliente legítimo dele e entrega:

1. uma **especificação** do protocolo: tipos de mensagem, campos e o significado de cada um, e a máquina de estados da conversa;
2. um **simulador** gerado a partir dessa especificação, que substitui o dispositivo diante do cliente legítimo;
3. uma **medida de fidelidade**: quanto o simulador gerado se comporta como o dispositivo original.

O objetivo principal é o item 2: chegar o mais perto possível de um simulador escrito à mão por quem conhece o dispositivo.

> **Estado:** pré-1.0, versão atual 0.4.0. Os comandos abaixo estão implementados; veja os limites conhecidos no [CHANGELOG.md](CHANGELOG.md) e o que vem depois em [docs/roadmap.md](docs/roadmap.md).

O nome vem de Camazotz, o deus-morcego maia do Xibalbá. O morcego entende um espaço que não vê pelo eco que volta; o Camazotz faz o mesmo com protocolos.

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

## Uso

```sh
# Infere a especificação de uma captura (resumo no terminal, JSON no arquivo)
camazotz infer corpus/modbus/capture.pcap -o spec.json
camazotz infer capture.pcapng --filter ip=192.0.2.10 --filter port=502 --manifest target.toml -o spec.json

# Grava a conversa entre um cliente legítimo e o dispositivo; depois infere a partir da gravação
camazotz relay --listen 127.0.0.1:5020 --upstream 192.0.2.10:502 --role server -o session.rec
# Em outro terminal, marque as ações enquanto o cliente as executa; o infer pode usar só uma delas
camazotz mark "login" -o session.rec
camazotz infer session.rec --label login -o login.json

# Dispositivo que fala UDP: mesma rotina, um datagrama por registro (--udp-idle-ms encerra a sessão de um peer calado)
camazotz relay --transport udp --listen 127.0.0.1:5683 --upstream 192.0.2.10:5683 --role server -o udp.rec

# Captura de uma interface de rede sem eBPF (exige build com `--features live` e libpcap)
camazotz capture --interface eth0 --filter "tcp port 502" -o out.pcapng --duration 60

# Serve a especificação como o dispositivo, respondendo por replay (log da sessão em JSON lines)
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --log session.jsonl
# Igual, recusando pedidos que a máquina de estados da conversa não permite naquele ponto (padrão: lenient, responde por replay e registra o desvio)
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --state-policy strict
# O mesmo, conferindo a prova de senha de cada pedido: a errada recebe a recusa gravada (ver docs/fidelity.md)
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --password-file password.txt

# Igual, no ritmo medido (padrão), o mais rápido possível ou em escala; a semente repete uma execução; mensagens do dispositivo por script
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --timing scaled:0.5 --seed 7 --events events.toml

# Igual, com identidades fictícias: um dispositivo, ou N dispositivos (portas 5020, 5021, 5022) com uma identidade cada
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --serial ZZ000001 --mac 02:00:5e:10:00:01
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --instances 3 --identity-seed 7

# Igual, como alvo de carga para um cliente diferente do gravado: 2000 dispositivos, casamento frouxo, log enxuto e contagens a cada 10 s
camazotz simulate --spec spec.json --recording capture.pcap --listen 0.0.0.0:20000 --instances 2000 --timing none --loose-match --log-detail errors --stats 10

# Vê a especificação sobre uma captura e a corrige à mão (veja docs/review.md)
camazotz view --spec spec.json capture.pcap --plain
camazotz review --spec spec.json capture.pcap

# Valida: quanto da captura a especificação explica e quão longe o simulador está da referência
camazotz coverage --spec spec.json capture.pcap [--json] [--min-percent 90]
camazotz diff --spec spec.json --a 192.0.2.10:502 --b 127.0.0.1:5020 --requests capture.pcap [--json]
# Igual, para dispositivos que discam para o servidor: escuta em duas portas e um dispositivo disca em cada uma (modo ativo, exige --allow-active)
camazotz diff --spec spec.json --listen-a 0.0.0.0:7400 --listen-b 0.0.0.0:7401 --allow-active --requests capture.pcap [--json]
camazotz accept --spec spec.json --script client.jsonl --capture capture.pcap --target 127.0.0.1:5020
# O que mudou entre duas versões de um protocolo (especificações ou capturas); saída 3 com --fail-on-change
camazotz compare --old v1.json --new v2.pcap [--json] [--fail-on-change breaking]
# Fidelidade por nível (N0 a N4) do simulador contra uma gravação; compara com uma execução anterior
camazotz fidelity --spec spec.json capture.pcap [--json] [--baseline anterior.json --fail-on-regression] [--min-percent 90]

# Dados com estado: guarda o que o cliente escreve em arquivos editáveis, e inspeciona ou zera
camazotz simulate --spec spec.json --recording capture.pcap --listen 127.0.0.1:5020 --state-dir ./state
camazotz state show --state-dir ./state
camazotz state reset --state-dir ./state

# Relatório em Markdown
camazotz emit report --spec spec.json --capture capture.pcap -o report.md

# Máquina de estados da conversa como diagrama (Mermaid ou Graphviz DOT; `infer --states-k 1..4` ajusta a fusão)
camazotz emit diagram --spec spec.json --format mermaid -o conversation.mmd

# O simulador como crate Rust e executável pronto, com ganchos para o comportamento próprio do dispositivo (N5; ver docs/hooks.md).
# O executável aceita todas as opções do `simulate`; com --manifest ele atende todos os canais. Ver docs/emit-simulator.md
camazotz emit simulator --spec spec.json --recording capture.pcap -o ./device-sim --camazotz-path /caminho/do/camazotz --build
./device-sim/bin/device-simulator --listen 127.0.0.1:5020
# Vários canais numa porta: cada conexão vai para o canal que reconhece o primeiro pedido dela
./device-sim/bin/device-simulator --listen web=127.0.0.1:20000 --listen media=127.0.0.1:20000 --instances 50

# Gerencia uma pasta de simuladores gerados: compila versões, roda frotas em segundo plano, salva configurações com nome
# (ver docs/sims-manager.md; o mesmo por MCP com `camazotz sims mcp`, ver docs/sims-mcp.md)
camazotz sims --root ./simuladores list
camazotz sims build sensor@v1.1.0
camazotz sims run sensor --instances 500 --set timing=none --save noite
camazotz sims ps
camazotz sims stop --all

# Dissector Lua para o Wireshark, com remontagem TCP (veja docs/dissector.md)
camazotz emit dissector --spec spec.json --capture capture.pcap -o proto.lua
# Descrição Kaitai Struct, crate Rust com parser `nom` e gramática de fuzzing (ver docs/emit.md)
camazotz emit kaitai --spec spec.json [--name NOME] [-o protocol.ksy]
camazotz emit nom --spec spec.json -o ./protocol-parser [--name NOME] [--capture capture.pcap]
camazotz emit fuzz --spec spec.json -o ./grammar [--direction client_to_device|device_to_client] [--max-depth 16]
# Compartilha com segurança: troca credenciais, seriais, MACs e IPs por valores fictícios consistentes
camazotz export --sanitize -o shareable.pcap capture.pcap
camazotz mask spec.json -o masked-spec.json [--mask-file rules.txt] [--seed 1]
# Tráfego cifrado com uma chave que você tem: TLS por key log (SSLKEYLOGFILE), ou qualquer cifra por plugin
camazotz infer capture.pcap --tls-keylog keys.log -o spec.json
camazotz infer capture.pcap --decrypt-plugin ./cipher.py --decrypt-plugin-arg=--key --decrypt-plugin-arg=k -o spec.json
```

`--tls-keylog` e `--decrypt-plugin` (com `--decrypt-plugin-arg`, repetível, e `--decrypt-plugin-timeout-ms`) valem em todo comando que lê captura ou gravação; as duas flags não convivem, e um canal do manifesto pode trazê-las como `tls_keylog` e `decrypt_plugin`. O protocolo de plugin está em [docs/v0.3.0/decrypt.md](docs/v0.3.0/decrypt.md#cipher-plugins). `--filter` aceita `ip=<endereço>`, `port=<porta>` ou `transport=tcp|udp` e pode se repetir. `--manifest` (com `--channel` quando o manifesto tem vários) informa o papel do dispositivo, a porta e o transporte; sem ele, use `--role server|client`. O `accept` lê um roteiro em JSON lines (`{"request": "<hex>", "expect": {"response": "<hex>"}}`). No `compare`, a key log ou o plugin vale para as duas capturas, então precisa cobrir ambas. `infer --label` não combina com decifração.

Códigos de saída: `0` sucesso; `1` falha (entrada ilegível ou inválida, rede, arquivo de saída); `2` uso incorreto; `3` o comando rodou, mas o resultado não passou (sessão do `accept` incompleta ou resultado abaixo de `--min-percent`); `4` nada a fazer: o `fidelity` não mediu nada (nenhuma troca ou nível se aplicou), ou o `infer` não achou nenhum tipo de pedido numa captura com mensagens dos dois lados (a especificação é gravada mesmo assim).

## Limites

- Tráfego cifrado sem a chave é detectado e avisado, não analisado.
- A lógica interna do dispositivo (N5) e o que nunca apareceu numa captura não são inferidos.
- Os modos ativos (sondagem, mutação) servem só para validar e só rodam com flag explícita contra um alvo declarado.

## Uso responsável

Capture só o tráfego que você tem autorização para capturar. Em dispositivos de produção, só de forma passiva; `relay` e modos ativos ficam para equipamento de bancada ou de homologação. Um simulador nunca pode se apresentar com a identidade (serial, MAC) de um dispositivo real em produção. Ver [SECURITY.md](SECURITY.md).

## Desenvolvimento

Rust 1.88 ou mais novo. Os comandos do CI estão no [CONTRIBUTING.md](CONTRIBUTING.md). Os alvos de teste ficam fora do repositório ([docs/targets.md](docs/targets.md)). O saneamento de capturas e especificações está em [docs/sanitizing.md](docs/sanitizing.md). O gerenciador de simuladores está em [docs/sims-manager.md](docs/sims-manager.md) (CLI e interface gráfica em `gui/`) e [docs/sims-mcp.md](docs/sims-mcp.md) (MCP). A documentação detalhada, em inglês, está em [`docs/`](docs).

## Licença

MIT. Ver [LICENSE](LICENSE).

## Aviso de responsabilidade

O Camazotz observa, retransmite, reproduz e imita tráfego de rede. Use-o só em equipamentos, redes e tráfego que sejam seus ou com os quais você tenha autorização expressa para trabalhar. Capturar ou interceptar comunicações, acessar dispositivos ou rodar os modos ativos sem essa autorização pode ser crime onde você está e pode violar contratos, licenças ou termos de uso.

Não use o Camazotz nem os simuladores que ele gera para:

- acessar, controlar ou perturbar sistemas que você não tem autorização para usar;
- contornar autenticação, criptografia, licenciamento ou outras proteções;
- apresentar um simulador a um sistema de produção como se fosse um dispositivo real, ou com a identidade (serial, MAC, credenciais) de um;
- publicar capturas, especificações ou relatórios com credenciais, identidades ou dados de terceiros sem o consentimento deles.

A responsabilidade pelo uso do Camazotz e pelo cumprimento das leis, contratos e políticas que se aplicam a você é só sua. O software é fornecido "no estado em que se encontra", sem garantia de qualquer tipo; os autores e colaboradores não respondem por danos, perdas ou consequências legais do seu uso, correto ou indevido (ver [LICENSE](LICENSE)). O Camazotz não tem vínculo com nenhum fabricante de dispositivo ou dono de protocolo, nem é endossado ou patrocinado por eles.
