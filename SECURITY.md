# Security policy

**English** · [Português (Brasil)](#política-de-segurança)

## Reporting a vulnerability

Report privately through GitHub's security advisories for this repository, not through a public issue. Include the version or commit, what you did and what happened.

## What is in scope

- Parsing of untrusted captures: a malformed `pcap`/`pcapng` or message that crashes Camazotz, makes it allocate without bound or read outside its input.
- `relay` and `simulate` exposed on a network: a peer that can crash them, exhaust them or make them send traffic to a host other than the declared target.
- Active modes running without the explicit flag, or against a target that was not declared.
- Sensitive-field masking that leaks what it should hide (credentials, serials) into a specification, report or exported capture.
- A generated simulator that takes an identity seen in a capture without the explicit flag.

## What is not in scope

- What a target does with traffic Camazotz relays or replays: Camazotz forwards what the legitimate client sent.
- Encrypted traffic Camazotz cannot read: that is a documented limit.

## Responsible use

Camazotz observes and imitates devices. Use it only on traffic and equipment you are authorised to work with:

- capture production equipment passively, with authorisation from whoever operates it;
- run `relay`, active learning and mutation only against bench or staging equipment;
- never connect a simulator to a production system under the identity of a real device;
- mask credentials before sharing a capture, a specification or a report.

---

# Política de segurança

- **Vulnerabilidade:** reporte em privado pelos security advisories do GitHub deste repositório, nunca por issue pública.
- **No escopo:** captura ou mensagem malformada que derruba o Camazotz ou o faz alocar sem limite; `relay` e `simulate` derrubáveis por um par na rede ou que mandam tráfego para outro host além do alvo declarado; modo ativo rodando sem a flag ou contra alvo não declarado; máscara de campos sensíveis que vaza credenciais ou seriais; simulador que assume uma identidade vista na captura sem a flag.
- **Fora do escopo:** o que o alvo faz com o tráfego que o Camazotz repassa ou repete; tráfego cifrado que o Camazotz não lê.
- **Uso responsável:** só com autorização; produção só de forma passiva; `relay` e modos ativos só em bancada ou homologação; nunca ligar um simulador à produção com a identidade de um dispositivo real; mascarar credenciais antes de compartilhar.
