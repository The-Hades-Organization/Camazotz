# Literature and related tools

There are many more papers than usable tools in this area. No maintained tool combines format inference, state inference and simulator generation with a fidelity measure.

## Message format inference

- Marshall A. Beddoe, *Network Protocol Analysis using Bioinformatics Algorithms* (Protocol Informatics project, Toorcon 2004). Sequence alignment (Needleman-Wunsch) applied to messages.
- Weidong Cui, Jayanthkumar Kannan, Helen J. Wang, *Discoverer: Automatic Protocol Reverse Engineering from Network Traces* (USENIX Security 2007).
- Stephan Kleber, Henning Kopp, Frank Kargl, *NEMESYS: Network Message Syntax Reverse Engineering by Analysis of the Intrinsic Structure of Individual Messages* (USENIX WOOT 2018).
- Jared Chandler, Adam Wick, Kathleen Fisher, *BinaryInferno: A Semantic-Driven Approach to Field Inference for Binary Message Formats* (NDSS 2023). Specialised detectors per field type; the model for Zotz's detectors.

## Emulation and replay from observation

- Corrado Leita, Ken Mermoud, Marc Dacier, *ScriptGen: an automated script generation tool for honeyd* (ACSAC 2005). State machine and response script from traffic.
- Weidong Cui, Vern Paxson, Nicholas Weaver, Randy H. Katz, *Protocol-Independent Adaptive Replay of Application Dialog* (RolePlayer, NDSS 2006). Mimics both client and server of a session.
- James Newsome, David Brumley, Jason Franklin, Dawn Song, *Replayer: Automatic Protocol Replay by Binary Analysis* (CCS 2006). Fields that depend on participant state.

## State machine learning

- Passive: k-tails, RPNI.
- Active: L* (Angluin), as implemented by LearnLib.

## Related tools

| Tool | What it does | Relation to Zotz |
|---|---|---|
| Netzob | Protocol reverse engineering from traffic | Closest existing tool; barely maintained, hard to use |
| [Pulsar](https://github.com/hgascon/pulsar) | Learns a model of a protocol from traffic, simulates communication with a real client or server, and fuzzes it | Also learns and simulates; its focus is stateful fuzzing. Last commit in June 2022 |
| Wireshark / TShark | Dissection of known protocols | Ground truth for the public corpus; target of the Lua dissector output |
| [REA](https://github.com/morluto/rea) | Agent-driven reverse engineering (native binaries via Ghidra/IDA, packet captures via TShark, replayable environments from HTTP recordings) | Support tool: checking inferred specifications against a reference binary with symbols; its environment manifest (stateful replay of JSON APIs with explicit fallback reasons) is a design reference for N0–N3 |
| [PRE-list](https://github.com/techge/PRE-list) | Community list of protocol reverse engineering tools and methods | Reading list |
