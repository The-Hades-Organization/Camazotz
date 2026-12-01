//! Crate Rust de um simulador independente: a especificação embutida, os ganchos de comportamento (N5) e a linha de
//! comando do `simulate`. O `src/hooks.rs` é do usuário: só é escrito quando ainda não existe; o resto se regenera.

use std::collections::{BTreeSet, HashMap};
use std::fmt::{self, Write as _};

use camazotz_spec::{AccessKind, MessageRole, MessageType, Spec, SpecError};

const MAIN: &str = include_str!("../templates/main.rs.tmpl");

/// De onde o crate gerado tira `camazotz-sim` e `camazotz-spec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CamazotzSource {
    /// Caminho local do repositório do Camazotz (a raiz que contém `crates/`).
    Path(String),
    /// Versão publicada.
    Version(String),
}

#[derive(Debug, Clone)]
pub struct SimulatorOptions {
    /// Nome do crate gerado (`[package] name`); só letras, dígitos, `-` e `_`.
    pub name: String,
    pub camazotz: CamazotzSource,
    /// Gravação em JSON lines (`{"direction": ..., "hex": ..., "delay_ms": ...}`); vira `recording.jsonl`.
    pub recording: String,
    /// Manifesto do alvo (TOML), quando há; vira `manifest.toml`, embutido no executável.
    pub manifest: Option<String>,
}

/// Arquivo do crate gerado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedFile {
    /// Caminho relativo à raiz do crate.
    pub path: String,
    pub contents: String,
    /// `true` quando o arquivo é do usuário: o chamador só o escreve se ele ainda não existir.
    pub write_once: bool,
}

#[derive(Debug)]
pub enum SimulatorError {
    Spec(SpecError),
    Name(String),
}

impl fmt::Display for SimulatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spec(err) => write!(f, "invalid specification: {err}"),
            Self::Name(name) => write!(f, "invalid crate name {name:?}: use letters, digits, '-' and '_'"),
        }
    }
}

impl std::error::Error for SimulatorError {}

/// Gera os arquivos do simulador a partir da especificação (JSON).
pub fn generate_simulator(spec_json: &str, options: &SimulatorOptions) -> Result<Vec<GeneratedFile>, SimulatorError> {
    let valid_name = !options.name.is_empty()
        && !options.name.starts_with(|c: char| c.is_ascii_digit() || c == '-')
        && options
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !valid_name {
        return Err(SimulatorError::Name(options.name.clone()));
    }
    let spec = Spec::from_json(spec_json).map_err(SimulatorError::Spec)?;
    let handlers = Handlers::of(&spec);
    let file = |path: &str, contents: String, write_once: bool| GeneratedFile {
        path: path.to_owned(),
        contents,
        write_once,
    };
    let (manifest_source, manifest_file) = match &options.manifest {
        Some(manifest) => (
            "Some(include_str!(\"../manifest.toml\"))",
            Some(file("manifest.toml", manifest.clone(), false)),
        ),
        None => ("None", None),
    };
    let main = MAIN
        .replace("{{NAME}}", &options.name)
        .replace("{{MANIFEST}}", manifest_source);
    let mut files = vec![
        file("Cargo.toml", cargo_toml(options), false),
        file("spec.json", spec_json.to_owned(), false),
        file("recording.jsonl", options.recording.clone(), false),
        file("src/main.rs", main, false),
        file("src/handlers.rs", handlers.render_handlers(), false),
        file("src/hooks.rs", handlers.render_hooks(), true),
        file("README.md", readme(options, &handlers), false),
    ];
    files.extend(manifest_file);
    Ok(files)
}

fn cargo_toml(options: &SimulatorOptions) -> String {
    let dependency = |crate_name: &str, features: &str| match &options.camazotz {
        CamazotzSource::Path(root) => {
            format!(
                "{crate_name} = {{ path = \"{}/crates/{crate_name}\"{features} }}",
                root.trim_end_matches('/')
            )
        }
        CamazotzSource::Version(version) => format!("{crate_name} = {{ version = \"{version}\"{features} }}"),
    };
    format!(
        "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n\n\
         # Mantém o simulador fora de qualquer workspace acima dele.\n[workspace]\n\n[dependencies]\n\
         {sim}\n{spec}\nclap = {{ version = \"4\", features = [\"derive\"] }}\n\
         tokio = {{ version = \"1\", features = [\"rt-multi-thread\", \"net\", \"signal\", \"macros\", \"time\"] }}\n",
        name = options.name,
        // `cli` traz as opções do `camazotz simulate`; `tls`, o `--tls-keylog`, ligado por padrão na linha de comando.
        sim = dependency("camazotz-sim", ", features = [\"cli\", \"tls\"]"),
        spec = dependency("camazotz-spec", ""),
    )
}

/// Um pedido que o dispositivo responde: o tipo da resposta liga ao método por `responds_to`.
struct Handler {
    /// Identificador Rust (sem prefixo/sufixo).
    ident: String,
    request_id: String,
    /// Tipos de resposta que usam este pedido.
    response_ids: Vec<String>,
    writes: bool,
    docs: Vec<String>,
}

struct Handlers {
    handlers: Vec<Handler>,
    /// Mensagens que o dispositivo manda sem pedido (iniciativa gravada).
    spontaneous: Vec<(String, String, Vec<String>)>,
}

/// Nome de tipo -> identificador Rust em minúsculas com `_`; garante letra na frente.
fn sanitize(id: &str) -> String {
    let mut out = String::new();
    for c in id.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let out = out.trim_matches('_').to_owned();
    if out.is_empty() || out.starts_with(|c: char| c.is_ascii_digit()) {
        format!("t_{out}")
    } else {
        out
    }
}

fn describe_fields(message: &MessageType) -> Vec<String> {
    message
        .fields
        .iter()
        .map(|field| {
            format!(
                "`{}` (offset {}, {} byte{})",
                field.name.replace('`', "'"),
                field.offset,
                field.width,
                if field.width == 1 { "" } else { "s" }
            )
        })
        .collect()
}

impl Handlers {
    fn of(spec: &Spec) -> Self {
        let write_messages: BTreeSet<&str> = spec
            .data
            .iter()
            .flat_map(|data| &data.access)
            .filter(|access| access.kind == AccessKind::Write)
            .map(|access| access.message.as_str())
            .collect();
        let mut taken: HashMap<String, usize> = HashMap::new();
        let mut unique = |id: &str| {
            let base = sanitize(id);
            let count = taken.entry(base.clone()).or_insert(0);
            *count += 1;
            if *count == 1 { base } else { format!("{base}_{count}") }
        };
        let mut handlers = Vec::new();
        let mut spontaneous = Vec::new();
        for message in &spec.messages {
            match message.role {
                MessageRole::Request => {
                    let response_ids: Vec<String> = spec
                        .messages
                        .iter()
                        .filter(|other| other.answers(&message.id))
                        .map(|other| other.id.clone())
                        .collect();
                    handlers.push(Handler {
                        ident: unique(&message.id),
                        request_id: message.id.clone(),
                        response_ids,
                        writes: write_messages.contains(message.id.as_str()),
                        docs: describe_fields(message),
                    });
                }
                MessageRole::Response if message.initiative.is_some() => {
                    spontaneous.push((unique(&message.id), message.id.clone(), describe_fields(message)));
                }
                MessageRole::Response => {}
            }
        }
        Self { handlers, spontaneous }
    }

    /// Cada tipo de resposta com o pedido cujo `_respond` o recebe. `before_respond` só sabe o tipo da resposta, então
    /// o tipo compartilhado por vários pedidos fica com o primeiro: um braço repetido no `match` seria inalcançável.
    fn respond_dispatch(&self) -> Vec<(&str, &Handler)> {
        let mut taken = BTreeSet::new();
        self.handlers
            .iter()
            .flat_map(|handler| handler.response_ids.iter().map(move |id| (id.as_str(), handler)))
            .filter(|(id, _)| taken.insert(*id))
            .collect()
    }

    fn render_handlers(&self) -> String {
        let mut out = String::from(
            "//! Gerado pelo Camazotz a partir da especificação: NÃO edite (é reescrito a cada `emit simulator`).\n\
             //! O comportamento próprio do dispositivo fica em `hooks.rs`, que implementa [`Handlers`].\n\n\
             #![allow(unused_variables, dead_code)]\n\n\
             use camazotz_sim::{Call, Hooks, ReplyEdit, SessionClosed, SessionOpened, WriteDecision};\n\n\
             /// Um método por tipo de pedido (e por mensagem espontânea) da especificação; todos têm implementação padrão\n\
             /// que não muda nada.\n\
             pub trait Handlers: Send + Sync {\n\
             \x20   /// A sessão abriu.\n    fn session_opened(&self, opened: SessionOpened) {}\n\n\
             \x20   /// A sessão fechou.\n    fn session_closed(&self, closed: SessionClosed<'_>) {}\n",
        );
        let dispatched = self.respond_dispatch();
        for handler in &self.handlers {
            if !handler.response_ids.is_empty() {
                let _ = write!(
                    out,
                    "\n    /// Antes da resposta ao pedido `{}`; `call.draft_field(nome)` lê o que o simulador montou.\n\
                     \x20   /// Campos do pedido: {}.\n",
                    handler.request_id,
                    list(&handler.docs),
                );
                for (response_id, owner) in &dispatched {
                    if owner.request_id != handler.request_id && handler.response_ids.iter().any(|id| id == response_id)
                    {
                        let _ = writeln!(
                            out,
                            "    /// A resposta `{response_id}` é compartilhada e passa só por `{}_respond`, não por aqui.",
                            owner.ident
                        );
                    }
                }
                let _ = writeln!(
                    out,
                    "    fn {}_respond(&self, call: &Call<'_>, edit: &mut ReplyEdit) {{}}",
                    handler.ident
                );
            }
            if handler.writes {
                let _ = write!(
                    out,
                    "\n    /// Escrita `{}`: devolva `WriteDecision::Reject(..)` para recusá-la.\n\
                     \x20   fn {}_write(&self, call: &Call<'_>) -> WriteDecision {{\n        WriteDecision::Accept\n    }}\n",
                    handler.request_id, handler.ident
                );
            }
        }
        for (ident, id, docs) in &self.spontaneous {
            let _ = write!(
                out,
                "\n    /// Antes de enviar a mensagem espontânea `{id}`. Campos: {}.\n\
                 \x20   fn {ident}_spontaneous(&self, call: &Call<'_>, edit: &mut ReplyEdit) {{}}\n",
                list(docs)
            );
        }
        out.push_str(
            "}\n\n/// Liga um [`Handlers`] aos ganchos do simulador, despachando pelo `id` do tipo da mensagem.\n",
        );
        out.push_str("pub struct Dispatch<H>(H);\n\nimpl<H: Handlers> Dispatch<H> {\n    pub fn new(handlers: H) -> Self {\n        Self(handlers)\n    }\n}\n\n");
        out.push_str("impl<H: Handlers> Hooks for Dispatch<H> {\n");
        out.push_str(
            "    fn session_opened(&self, opened: SessionOpened) {\n        self.0.session_opened(opened);\n    }\n\n",
        );
        out.push_str("    fn session_closed(&self, closed: SessionClosed<'_>) {\n        self.0.session_closed(closed);\n    }\n\n");
        out.push_str("    fn on_write(&self, call: &Call<'_>) -> WriteDecision {\n        match call.message_type {\n");
        for handler in self.handlers.iter().filter(|handler| handler.writes) {
            let _ = writeln!(
                out,
                "            {:?} => self.0.{}_write(call),",
                handler.request_id, handler.ident
            );
        }
        out.push_str("            _ => WriteDecision::Accept,\n        }\n    }\n\n");
        out.push_str("    fn before_respond(&self, call: &Call<'_>, edit: &mut ReplyEdit) {\n        match call.message_type {\n");
        for handler in &self.handlers {
            let patterns: Vec<String> = dispatched
                .iter()
                .filter(|(_, owner)| owner.request_id == handler.request_id)
                .map(|(id, _)| format!("{id:?}"))
                .collect();
            if patterns.is_empty() {
                continue;
            }
            let _ = writeln!(
                out,
                "            {} => self.0.{}_respond(call, edit),",
                patterns.join(" | "),
                handler.ident
            );
        }
        out.push_str("            _ => {}\n        }\n    }\n\n");
        out.push_str("    fn on_spontaneous(&self, call: &Call<'_>, edit: &mut ReplyEdit) {\n        match call.message_type {\n");
        for (ident, id, _) in &self.spontaneous {
            let _ = writeln!(out, "            {id:?} => self.0.{ident}_spontaneous(call, edit),");
        }
        out.push_str("            _ => {}\n        }\n    }\n}\n");
        out
    }

    fn render_hooks(&self) -> String {
        let mut out = String::from(
            "//! O comportamento próprio do dispositivo. Este arquivo é seu: `emit simulator` não o sobrescreve.\n\
             //! Sobrescreva em `impl Handlers for Behavior` só o que quiser mudar; o resto segue a especificação.\n\n\
             use crate::handlers::Handlers;\n\n\
             /// Estado próprio do dispositivo fica aqui (atrás de `Mutex` ou átomos: a mesma instância atende todas as\n\
             /// sessões).\n\
             #[derive(Default)]\n\
             pub struct Behavior;\n\n\
             impl Handlers for Behavior {\n",
        );
        out.push_str("    // Exemplo (ajuste ao tipo que quiser):\n");
        if let Some(handler) = self.handlers.iter().find(|handler| !handler.response_ids.is_empty()) {
            let _ = write!(
                out,
                "    //\n    // fn {}_respond(&self, call: &camazotz_sim::Call<'_>, edit: &mut camazotz_sim::ReplyEdit) {{\n\
                 \x20   //     if let Some(bytes) = call.draft_field(\"campo\") {{\n\
                 \x20   //         edit.set_field(\"campo\", bytes.to_vec());\n\
                 \x20   //     }}\n    // }}\n",
                handler.ident
            );
        }
        out.push_str("}\n");
        out
    }
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        "nenhum".to_owned()
    } else {
        items.join(", ")
    }
}

fn readme(options: &SimulatorOptions, handlers: &Handlers) -> String {
    let mut out = format!(
        "# {name}\n\nDevice simulator generated by Camazotz (`emit simulator`).\n\n```sh\ncargo run --release -- --listen 127.0.0.1:0\n```\n\n\
         The specification (`spec.json`) and the recording (`recording.jsonl`) are built in{manifest}. `--spec` \
         and `--recording` replace them; `--manifest` and `--channel` apply only together with `--recording FILE`. Every \
         other option is the one of `camazotz simulate` (`--help` lists them). The hooks are matched by the message type \
         ids of the built-in specification: with another `--spec`, a hook whose id is gone is not called.\n\n\
         ## Own behavior\n\nEdit `src/hooks.rs`: `emit simulator` never overwrites it. `src/handlers.rs` is regenerated on \
         every run and has one method per message type:\n\n",
        name = options.name,
        manifest = if options.manifest.is_some() {
            ", and so is the target manifest (`manifest.toml`)"
        } else {
            ""
        }
    );
    let dispatched = handlers.respond_dispatch();
    for handler in &handlers.handlers {
        if dispatched
            .iter()
            .any(|(_, owner)| owner.request_id == handler.request_id)
        {
            let _ = writeln!(
                out,
                "- `{}_respond`: reply to request `{}`",
                handler.ident, handler.request_id
            );
        }
        for (response_id, owner) in &dispatched {
            if owner.request_id != handler.request_id && handler.response_ids.iter().any(|id| id == response_id) {
                let _ = writeln!(
                    out,
                    "- reply `{response_id}` to request `{}` goes through `{}_respond`",
                    handler.request_id, owner.ident
                );
            }
        }
        if handler.writes {
            let _ = writeln!(out, "- `{}_write`: write `{}`", handler.ident, handler.request_id);
        }
    }
    for (ident, id, _) in &handlers.spontaneous {
        let _ = writeln!(out, "- `{ident}_spontaneous`: device-initiated message `{id}`");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_lowercase_snake_case_and_start_with_a_letter() {
        assert_eq!(sanitize("Read-Holding.Request"), "read_holding_request");
        assert_eq!(sanitize("0x03"), "t_0x03");
        assert_eq!(sanitize("--"), "t_");
    }

    #[test]
    fn a_response_shared_by_two_requests_gets_a_single_match_arm() {
        let handler = |ident: &str| Handler {
            ident: ident.to_owned(),
            request_id: ident.to_owned(),
            response_ids: vec!["shared".to_owned()],
            writes: false,
            docs: Vec::new(),
        };
        let handlers = Handlers {
            handlers: vec![handler("first"), handler("second")],
            spontaneous: Vec::new(),
        };
        let code = handlers.render_handlers();
        assert_eq!(code.matches("\"shared\" =>").count(), 1, "{code}");
        assert!(
            code.contains("\"shared\" => self.0.first_respond(call, edit),"),
            "{code}"
        );
        assert!(code.contains("fn second_respond"), "{code}");
        assert!(code.contains("passa só por `first_respond`"), "{code}");
        let options = SimulatorOptions {
            name: "device".to_owned(),
            camazotz: CamazotzSource::Version("0.4".to_owned()),
            recording: String::new(),
            manifest: None,
        };
        let readme = readme(&options, &handlers);
        assert!(!readme.contains("`second_respond`"), "{readme}");
        assert!(
            readme.contains("to request `second` goes through `first_respond`"),
            "{readme}"
        );
    }

    #[test]
    fn only_the_hooks_file_is_write_once_and_a_bad_name_is_refused() {
        let spec = camazotz_spec::Spec::new(camazotz_spec::Protocol {
            name: "target-01".to_owned(),
            transport: camazotz_spec::Transport::Tcp,
            device_role: camazotz_spec::DeviceRole::Server,
            port: None,
            decryption: None,
        })
        .to_json()
        .unwrap();
        let mut options = SimulatorOptions {
            name: "device".to_owned(),
            camazotz: CamazotzSource::Path("/src/camazotz/".to_owned()),
            recording: String::new(),
            manifest: None,
        };
        let files = generate_simulator(&spec, &options).unwrap();
        let once: Vec<&str> = files.iter().filter(|f| f.write_once).map(|f| f.path.as_str()).collect();
        assert_eq!(once, ["src/hooks.rs"]);
        let manifest = &files.iter().find(|f| f.path == "Cargo.toml").unwrap().contents;
        assert!(
            manifest.contains("path = \"/src/camazotz/crates/camazotz-sim\""),
            "{manifest}"
        );
        options.manifest = Some("id = \"target-01\"\n".to_owned());
        let with_manifest = generate_simulator(&spec, &options).unwrap();
        let contents = |path: &str| &with_manifest.iter().find(|f| f.path == path).unwrap().contents;
        assert_eq!(contents("manifest.toml"), "id = \"target-01\"\n");
        assert!(contents("src/main.rs").contains("Some(include_str!(\"../manifest.toml\"))"));
        assert!(files.iter().all(|f| f.path != "manifest.toml"));
        options.name = "9x".to_owned();
        assert!(matches!(
            generate_simulator(&spec, &options),
            Err(SimulatorError::Name(_))
        ));
    }
}
