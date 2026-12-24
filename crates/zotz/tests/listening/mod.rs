//! O endereço que um processo do `zotz` abriu. Os testes pedem a porta 0 e leem a porta no aviso do processo: escolher
//! uma porta livre no teste e soltá-la para o processo abrir deixa uma janela em que ela é de outro, seja um teste que
//! a sorteou, seja um processo recém-criado que ainda carrega uma cópia do socket do teste.

use std::io::{BufRead, BufReader};
use std::process::Child;

const SIMULATOR_NOTICE: &str = "simulator listening on ";

/// A porta em que o `simulate` escuta. O processo tem de ter sido criado com stderr em pipe; o resto do stderr é lido e
/// descartado, para ele nunca parar num pipe cheio.
pub fn simulator_port(child: &mut Child) -> u16 {
    let mut stderr = BufReader::new(child.stderr.take().expect("piped stderr"));
    let port = (&mut stderr)
        .lines()
        .map(|line| line.expect("stderr is UTF-8"))
        .find_map(|line| {
            let address = line.strip_prefix(SIMULATOR_NOTICE)?.split(' ').next()?;
            address.rsplit_once(':')?.1.parse().ok()
        })
        .expect("the simulator says where it listens");
    std::thread::spawn(move || std::io::copy(&mut stderr, &mut std::io::sink()));
    port
}
