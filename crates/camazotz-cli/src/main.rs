//! Linha de comando `camazotz`. Por enquanto só lista os subcomandos planejados.

const USAGE: &str = "\
camazotz: protocol reverse engineering from traffic, and simulators from the result

Planned commands (none implemented yet, see docs/roadmap.md):
  infer      infer a specification from a capture
  relay      record a conversation between a legitimate client and a device
  simulate   serve a specification as a simulated device
  diff       send the same sequence to a real target and a simulator and compare
  emit       generate a report, a dissector or a simulator crate
";

fn main() {
    print!("{USAGE}");
}
