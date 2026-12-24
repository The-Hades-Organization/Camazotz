//! Os endereços que o `diff` abriu no modo de escuta. Os testes pedem a porta 0 e leem as duas no aviso: uma porta
//! escolhida no teste e solta para o `diff` abrir pode ser tomada por outro teste, ou seguir ocupada por um processo
//! recém-criado que ainda carrega uma cópia do socket.

use std::io::{BufRead, BufReader};
use std::process::Child;

/// Espera o aviso em stderr (as portas já estão abertas) e devolve o endereço do dispositivo A e o do B.
pub fn addresses(child: &mut Child) -> (String, String) {
    let mut announcement = String::new();
    let stderr = child.stderr.as_mut().expect("piped stderr");
    BufReader::new(stderr)
        .read_line(&mut announcement)
        .expect("read the announcement");
    announcement
        .trim_end()
        .strip_prefix("waiting for device A on ")
        .and_then(|rest| rest.split_once(" and device B on "))
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .unwrap_or_else(|| panic!("unexpected: {announcement}"))
}
