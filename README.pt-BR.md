# Camazotz

[English](README.md) · **Português (Brasil)**

Engenharia reversa de protocolos a partir do tráfego, e simuladores de dispositivos gerados a partir do resultado.

O Camazotz recebe o tráfego entre um dispositivo e o cliente legítimo dele e entrega:

1. uma **especificação** do protocolo: tipos de mensagem, campos e o significado de cada um, e a máquina de estados da conversa;
2. um **simulador** gerado a partir dessa especificação, que substitui o dispositivo diante do cliente legítimo;
3. uma **medida de fidelidade**: quanto o simulador gerado se comporta como o dispositivo original.

O objetivo principal é o item 2: chegar o mais perto possível de um simulador escrito à mão por quem conhece o dispositivo.

> **Estado:** fase de desenho. O workspace compila, mas nenhum comando está implementado. Ver [docs/roadmap.md](docs/roadmap.md).

O nome vem de Camazotz, o deus-morcego maia do Xibalbá. O morcego entende um espaço que não vê pelo eco que volta; o Camazotz faz o mesmo com protocolos.

## Como funciona

1. **Captura.** Lê `pcap`/`pcapng` ou grava uma conversa ao vivo com o `relay`, um proxy TCP entre o cliente e o dispositivo que sabe a direção de cada mensagem.
2. **Inferência.** Acha as fronteiras das mensagens, agrupa por tipo, divide em campos e classifica cada campo (constante, tamanho, contador, enumeração, string, checksum, timestamp, ID de sessão, eco). Toda inferência tem nota de confiança.
3. **Simulação.** Serve a especificação como um dispositivo falso, ou como um cliente falso quando é o dispositivo que disca.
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

## Limites

- Tráfego cifrado sem a chave é detectado e avisado, não analisado.
- A lógica interna do dispositivo (N5) e o que nunca apareceu numa captura não são inferidos.
- Os modos ativos (sondagem, mutação) servem só para validar e só rodam com flag explícita contra um alvo declarado.

## Uso responsável

Capture só o tráfego que você tem autorização para capturar. Em dispositivos de produção, só de forma passiva; `relay` e modos ativos ficam para equipamento de bancada ou de homologação. Um simulador nunca pode se apresentar com a identidade (serial, MAC) de um dispositivo real em produção. Ver [SECURITY.md](SECURITY.md).

## Desenvolvimento

Rust 1.88 ou mais novo. Os comandos do CI estão no [CONTRIBUTING.md](CONTRIBUTING.md). Os alvos de teste ficam fora do repositório ([docs/targets.md](docs/targets.md)). A documentação detalhada, em inglês, está em [`docs/`](docs).
