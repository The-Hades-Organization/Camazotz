//! Iniciar, listar e parar uma execução de verdade, com um simulador falso (um script que só espera).

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use camazotz_sims::options::common_options;
use camazotz_sims::{Catalog, Paths, RunConfig, run};

#[test]
fn given_a_built_version_when_starting_and_stopping_then_the_run_is_listed_alive_and_then_removed() {
    let dir = std::env::temp_dir().join(format!("camazotz-sims-lifecycle-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let binary = dir.join("sims/sensor/v1.0.0/bin/sensor");
    fs::create_dir_all(binary.parent().unwrap()).unwrap();
    fs::write(
        &binary,
        "#!/bin/sh\necho \"started $*\"\nwhile true; do sleep 0.1; done\n",
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    let paths = Paths::new(dir.join("sims"), &dir.join("config"), &dir.join("state"));
    let catalog = Catalog::scan(&paths.root).unwrap();
    let version = catalog.find("sensor", None).unwrap();
    let config = RunConfig {
        instances: 2,
        listen: "127.0.0.1:47000".parse().unwrap(),
        ..RunConfig::default()
    };

    let record = run::start(&paths, version, &config, &common_options(), Some("night")).unwrap();
    let listed = run::list(&paths).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].alive);
    assert_eq!(listed[0].record.saved_as.as_deref(), Some("night"));
    let again = run::start(&paths, version, &config, &common_options(), None).unwrap_err();
    assert!(again.to_string().contains("already listens"), "{again}");
    wait_for_output(&record.output);
    let output = run::output_tail(&record, 5).unwrap();
    assert!(
        output[0].starts_with("started --listen 127.0.0.1:47000 --instances 2 --log"),
        "{output:?}"
    );

    run::stop(&paths, &record.id).unwrap();
    assert!(run::list(&paths).unwrap().is_empty());
    assert!(!run::alive(record.pid, &record.invocation.program));
    fs::remove_dir_all(&dir).unwrap();
}

fn wait_for_output(path: &Path) {
    for _ in 0..50 {
        if fs::metadata(path).is_ok_and(|meta| meta.len() > 0) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
