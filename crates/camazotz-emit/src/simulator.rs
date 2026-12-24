//! Crate Rust de um simulador independente: a especificação embutida, os ganchos de comportamento (N5) e a linha de
//! comando do `simulate`. O `src/hooks.rs` é do usuário: só é escrito quando ainda não existe; o resto se regenera.

use std::collections::{BTreeSet, HashMap};
use std::fmt::{self, Write as _};

use camazotz_spec::{AccessKind, MessageRole, MessageType, Spec, SpecError};

const MAIN: &str = include_str!("../templates/main.rs.tmpl");
const MAIN_CHANNELS: &str = include_str!("../templates/main_channels.rs.tmpl");

/// Nomes que não podem ser módulo Rust.
const KEYWORDS: &[&str] = &[
    "abstract", "as", "async", "await", "become", "box", "break", "const", "continue", "crate", "do", "dyn", "else",
    "enum", "extern", "false", "final", "fn", "for", "gen", "if", "impl", "in", "let", "loop", "macro", "match", "mod",
    "move", "mut", "override", "priv", "pub", "ref", "return", "self", "static", "struct", "super", "trait", "true",
    "try", "type", "typeof", "union", "unsafe", "unsized", "use", "virtual", "where", "while", "yield",
];

/// De onde o crate gerado tira `camazotz-sim` e `camazotz-spec`. Não há a opção de versão do crates.io: os crates não
/// estão publicados, e quem registrasse os nomes rodaria código no build de cada simulador gerado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CamazotzSource {
    /// Caminho local do repositório do Camazotz (a raiz que contém `crates/`).
    Path(String),
    /// Repositório git numa revisão fixa (commit, tag ou branch).
    Git { url: String, rev: String },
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

/// Um canal de um executável que serve vários.
#[derive(Debug, Clone)]
pub struct SimulatorChannel {
    /// Nome no manifesto; só letras, dígitos, `-` e `_`.
    pub name: String,
    /// Especificação do canal (JSON).
    pub spec: String,
    /// Gravação do canal, em JSON lines.
    pub recording: String,
}

#[derive(Debug, Clone)]
pub struct ChannelsSimulatorOptions {
    /// Nome do crate gerado, com a mesma regra de [`SimulatorOptions::name`].
    pub name: String,
    pub camazotz: CamazotzSource,
    /// Manifesto do alvo (TOML), de onde saem as portas padrão.
    pub manifest: String,
    pub channels: Vec<SimulatorChannel>,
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
    /// Nome de canal que não serve de arquivo, módulo ou valor de linha de comando.
    ChannelName(String),
    /// Dois canais que dariam o mesmo módulo.
    ChannelModule(String, String),
}

impl fmt::Display for SimulatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spec(err) => write!(f, "invalid specification: {err}"),
            Self::Name(name) => write!(f, "invalid crate name {name:?}: use letters, digits, '-' and '_'"),
            Self::ChannelName(name) => write!(f, "invalid channel name {name:?}: use letters, digits, '-' and '_'"),
            Self::ChannelModule(first, second) => {
                write!(
                    f,
                    "channels {first:?} and {second:?} give the same module name: rename one of them"
                )
            }
        }
    }
}

impl std::error::Error for SimulatorError {}

/// Gera os arquivos do simulador a partir da especificação (JSON).
pub fn generate_simulator(spec_json: &str, options: &SimulatorOptions) -> Result<Vec<GeneratedFile>, SimulatorError> {
    check_crate_name(&options.name)?;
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
        file("Cargo.toml", cargo_toml(&options.name, &options.camazotz), false),
        file("spec.json", spec_json.to_owned(), false),
        file("recording.jsonl", options.recording.clone(), false),
        file("src/main.rs", main, false),
        file("src/handlers.rs", handlers.render_handlers(), false),
        file("src/hooks.rs", handlers.render_hooks("crate::handlers"), true),
        file("README.md", readme(options, &handlers), false),
    ];
    files.extend(manifest_file);
    Ok(files)
}

fn check_crate_name(name: &str) -> Result<(), SimulatorError> {
    let valid = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit() || c == '-')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if valid {
        Ok(())
    } else {
        Err(SimulatorError::Name(name.to_owned()))
    }
}

/// O módulo Rust de cada canal, na ordem dos canais. O nome não depende dos outros canais: o `hooks` do usuário não
/// pode mudar de arquivo quando o manifesto ganha ou perde um canal.
fn channel_modules(channels: &[SimulatorChannel]) -> Result<Vec<String>, SimulatorError> {
    let mut taken: HashMap<String, &str> = HashMap::new();
    channels
        .iter()
        .map(|channel| {
            let name = channel.name.as_str();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                return Err(SimulatorError::ChannelName(name.to_owned()));
            }
            let mut module = sanitize(name);
            if KEYWORDS.contains(&module.as_str()) {
                module.push_str("_channel");
            }
            match taken.insert(module.clone(), name) {
                Some(other) => Err(SimulatorError::ChannelModule(other.to_owned(), name.to_owned())),
                None => Ok(module),
            }
        })
        .collect()
}

/// Gera um simulador que serve todos os canais: spec e gravação em `channels/<canal>/`, métodos e ganchos num módulo
/// por canal (os ids de mensagem só são únicos dentro de uma especificação).
pub fn generate_channels_simulator(options: &ChannelsSimulatorOptions) -> Result<Vec<GeneratedFile>, SimulatorError> {
    check_crate_name(&options.name)?;
    let modules = channel_modules(&options.channels)?;
    let file = |path: String, contents: String, write_once: bool| GeneratedFile {
        path,
        contents,
        write_once,
    };
    let mut files = vec![
        file(
            "Cargo.toml".to_owned(),
            cargo_toml(&options.name, &options.camazotz),
            false,
        ),
        file("manifest.toml".to_owned(), options.manifest.clone(), false),
    ];
    let mut declarations = String::new();
    let mut entries = String::new();
    let mut methods = String::new();
    for (channel, module) in options.channels.iter().zip(&modules) {
        let spec = Spec::from_json(&channel.spec).map_err(SimulatorError::Spec)?;
        let handlers = Handlers::of(&spec);
        let name = &channel.name;
        let _ = writeln!(declarations, "    pub mod {module};");
        let _ = write!(
            entries,
            "        BuiltInChannel {{\n            name: \"{name}\",\n            \
             spec: include_str!(\"../channels/{name}/spec.json\"),\n            \
             recording: include_str!(\"../channels/{name}/recording.jsonl\"),\n            \
             hooks: Some(Arc::new(handlers::{module}::Dispatch::new(hooks::{module}::Behavior::default()))),\n        \
             }},\n"
        );
        let _ = write!(
            methods,
            "\n### Channel `{name}` (`src/hooks/{module}.rs`)\n\n{}",
            method_list(&handlers)
        );
        files.extend([
            file(format!("channels/{name}/spec.json"), channel.spec.clone(), false),
            file(
                format!("channels/{name}/recording.jsonl"),
                channel.recording.clone(),
                false,
            ),
            file(format!("src/handlers/{module}.rs"), handlers.render_handlers(), false),
            file(
                format!("src/hooks/{module}.rs"),
                handlers.render_hooks(&format!("crate::handlers::{module}")),
                true,
            ),
        ]);
    }
    let main = MAIN_CHANNELS
        .replace("{{MODULES}}", &declarations)
        .replace("{{CHANNELS}}", &entries)
        .replace("{{NAME}}", &options.name);
    files.push(file("src/main.rs".to_owned(), main, false));
    files.push(file("README.md".to_owned(), channels_readme(options, &methods), false));
    Ok(files)
}

fn channels_readme(options: &ChannelsSimulatorOptions, methods: &str) -> String {
    let names: Vec<String> = options.channels.iter().map(|c| format!("`{}`", c.name)).collect();
    format!(
        "# {name}\n\nDevice simulator generated by Camazotz (`emit simulator`) with the channels {channels}.\n\n\
         ```sh\ncargo run --release\n```\n\n\
         Each channel listens on its manifest port on `127.0.0.1`; `--listen <channel>=<addr>` moves one and \
         `--channel <channel>` serves only one. `--log`, `--events`, `--password-file`, `--connect` and `--state-dir` \
         also take `<channel>=<value>`. Every other option is the one of `camazotz simulate` and applies to all \
         channels (`--help` lists them). `--spec` and `--recording` replace the source of the channel named by \
         `--channel`.\n\n## Own behavior\n\nEdit the hooks file of the channel, named below: `emit simulator` never overwrites it. \
         The matching file in `src/handlers/` is regenerated on every run and has one method per message type:\n{methods}",
        name = options.name,
        channels = names.join(", ")
    )
}

fn cargo_toml(name: &str, camazotz: &CamazotzSource) -> String {
    let dependency = |crate_name: &str, features: &str| match camazotz {
        CamazotzSource::Path(root) => {
            format!(
                "{crate_name} = {{ path = \"{}/crates/{crate_name}\"{features} }}",
                root.trim_end_matches('/')
            )
        }
        CamazotzSource::Git { url, rev } => {
            format!("{crate_name} = {{ git = \"{url}\", rev = \"{rev}\"{features} }}")
        }
    };
    format!(
        "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n\n\
         # Mantém o simulador fora de qualquer workspace acima dele.\n[workspace]\n\n[dependencies]\n\
         {sim}\n{spec}\nclap = {{ version = \"4\", features = [\"derive\"] }}\n\
         tokio = {{ version = \"1\", features = [\"rt-multi-thread\", \"net\", \"signal\", \"macros\", \"time\"] }}\n",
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

    /// Cada tipo de resposta com os pedidos que ela atende, o primeiro na frente. A resposta de vários pedidos é
    /// despachada pelo tipo do pedido; sem reconhecê-lo, vale o primeiro.
    fn respond_dispatch(&self) -> Vec<(&str, Vec<&Handler>)> {
        let mut dispatch: Vec<(&str, Vec<&Handler>)> = Vec::new();
        for handler in &self.handlers {
            for id in &handler.response_ids {
                match dispatch.iter_mut().find(|(known, _)| *known == id.as_str()) {
                    Some((_, owners)) => owners.push(handler),
                    None => dispatch.push((id.as_str(), vec![handler])),
                }
            }
        }
        dispatch
    }

    fn render_handlers(&self) -> String {
        let mut out = String::from(
            "//! Gerado pelo Camazotz a partir da especificação: NÃO edite (é reescrito a cada `emit simulator`).\n\
             //! O comportamento próprio do dispositivo fica no arquivo de ganchos do usuário, que implementa [`Handlers`].\n\n\
             #![allow(unused_variables, dead_code)]\n\n\
             use camazotz_sim::{Call, HookReply, Hooks, ReplyEdit, SessionClosed, SessionOpened, WriteDecision};\n\n\
             /// Um método por tipo de pedido (e por mensagem espontânea) da especificação; todos têm implementação padrão,\n\
             /// que não muda nada ou, numa resposta compartilhada, chama o método do primeiro pedido dela.\n\
             pub trait Handlers: Send + Sync {\n\
             \x20   /// A sessão abriu.\n    fn session_opened(&self, opened: SessionOpened) {}\n\n\
             \x20   /// A sessão fechou.\n    fn session_closed(&self, closed: SessionClosed<'_>) {}\n\n\
             \x20   /// Um pedido que a especificação não sabe responder (tipo desconhecido, com `call.message_type` vazio, ou sem\n\
             \x20   /// troca gravada que sirva). `Some` responde com a mensagem montada aqui, opcionalmente depois de uma espera;\n\
             \x20   /// `None` mantém o silêncio.\n\
             \x20   fn answer_unknown(&self, call: &Call<'_>) -> Option<HookReply> {\n        None\n    }\n\n\
             \x20   /// Antes de uma resposta cujo tipo não tem método próprio aqui (não responde a um pedido declarado na\n\
             \x20   /// especificação); `call.message_type` diz o tipo e `call.request` traz o pedido.\n\
             \x20   fn respond_other(&self, call: &Call<'_>, edit: &mut ReplyEdit) {}\n",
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
                let body = match fallback(handler, &dispatched) {
                    Some(first) => format!("{{\n        self.{}_respond(call, edit)\n    }}", first.ident),
                    None => "{}".to_owned(),
                };
                let _ = writeln!(
                    out,
                    "    fn {}_respond(&self, call: &Call<'_>, edit: &mut ReplyEdit) {body}",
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
        out.push_str(
            "    fn answer_unknown(&self, call: &Call<'_>) -> Option<HookReply> {\n        self.0.answer_unknown(call)\n    }\n\n",
        );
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
                .filter(|(_, owners)| owners.len() == 1 && owners[0].request_id == handler.request_id)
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
        for (id, owners) in dispatched.iter().filter(|(_, owners)| owners.len() > 1) {
            let _ = writeln!(out, "            {id:?} => match call.request_type() {{");
            for owner in &owners[1..] {
                let _ = writeln!(
                    out,
                    "                Some({:?}) => self.0.{}_respond(call, edit),",
                    owner.request_id, owner.ident
                );
            }
            let _ = writeln!(
                out,
                "                _ => self.0.{}_respond(call, edit),\n            }},",
                owners[0].ident
            );
        }
        out.push_str("            _ => self.0.respond_other(call, edit),\n        }\n    }\n\n");
        out.push_str("    fn on_spontaneous(&self, call: &Call<'_>, edit: &mut ReplyEdit) {\n        match call.message_type {\n");
        for (ident, id, _) in &self.spontaneous {
            let _ = writeln!(out, "            {id:?} => self.0.{ident}_spontaneous(call, edit),");
        }
        out.push_str("            _ => {}\n        }\n    }\n}\n");
        out
    }

    fn render_hooks(&self, handlers_path: &str) -> String {
        let mut out = format!(
            "//! O comportamento próprio do dispositivo. Este arquivo é seu: `emit simulator` não o sobrescreve.\n\
             //! Sobrescreva em `impl Handlers for Behavior` só o que quiser mudar; o resto segue a especificação.\n\n\
             use {handlers_path}::Handlers;\n\n\
             /// Estado próprio do dispositivo fica aqui (atrás de `Mutex` ou átomos: a mesma instância atende todas as\n\
             /// sessões).\n\
             #[derive(Default)]\n\
             pub struct Behavior;\n\n\
             impl Handlers for Behavior {{\n"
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

/// O pedido cujo método vale quando o deste não é sobrescrito: só quando todas as respostas dele são compartilhadas e
/// têm o mesmo primeiro pedido. Um `hooks` escrito para tratar todos no método do primeiro continua valendo.
fn fallback<'a>(handler: &Handler, dispatched: &[(&str, Vec<&'a Handler>)]) -> Option<&'a Handler> {
    let mut firsts = handler.response_ids.iter().map(|id| {
        let (_, owners) = dispatched.iter().find(|(known, _)| *known == id.as_str())?;
        owners
            .first()
            .copied()
            .filter(|first| first.request_id != handler.request_id)
    });
    let first = firsts.next()??;
    firsts
        .all(|other| other.is_some_and(|other| other.request_id == first.request_id))
        .then_some(first)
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
    out.push_str(&method_list(handlers));
    out
}

/// Os métodos que o usuário pode sobrescrever, um por linha.
fn method_list(handlers: &Handlers) -> String {
    let mut out = String::new();
    for handler in &handlers.handlers {
        if !handler.response_ids.is_empty() {
            let _ = writeln!(
                out,
                "- `{}_respond`: reply to request `{}`",
                handler.ident, handler.request_id
            );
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
    fn a_response_shared_by_two_requests_is_dispatched_by_the_request_type() {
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
            code.contains("Some(\"second\") => self.0.second_respond(call, edit),"),
            "{code}"
        );
        assert!(code.contains("_ => self.0.first_respond(call, edit),"), "{code}");
        // Quem só sobrescreveu o método do primeiro continua atendendo o segundo.
        let forward = "fn second_respond(&self, call: &Call<'_>, edit: &mut ReplyEdit) {\n        self.first_respond(";
        assert!(code.contains(forward), "{code}");
        assert!(
            code.contains("fn first_respond(&self, call: &Call<'_>, edit: &mut ReplyEdit) {}"),
            "{code}"
        );
    }

    fn empty_spec() -> String {
        Spec::new(camazotz_spec::Protocol {
            name: "target-01".to_owned(),
            transport: camazotz_spec::Transport::Tcp,
            device_role: camazotz_spec::DeviceRole::Server,
            port: None,
            decryption: None,
        })
        .to_json()
        .unwrap()
    }

    fn channels_options(names: &[&str]) -> ChannelsSimulatorOptions {
        ChannelsSimulatorOptions {
            name: "device".to_owned(),
            camazotz: CamazotzSource::Path("/src/camazotz".to_owned()),
            manifest: "id = \"target-01\"\n".to_owned(),
            channels: names
                .iter()
                .map(|&name| SimulatorChannel {
                    name: name.to_owned(),
                    spec: empty_spec(),
                    recording: String::new(),
                })
                .collect(),
        }
    }

    #[test]
    fn given_two_channels_when_generating_then_each_gets_its_sources_and_its_own_hooks() {
        let files = generate_channels_simulator(&channels_options(&["bus", "mod"])).unwrap();
        let once: Vec<&str> = files.iter().filter(|f| f.write_once).map(|f| f.path.as_str()).collect();
        // `mod` é palavra reservada: o módulo ganha sufixo, os arquivos do canal mantêm o nome.
        assert_eq!(once, ["src/hooks/bus.rs", "src/hooks/mod_channel.rs"]);
        let contents = |path: &str| &files.iter().find(|f| f.path == path).unwrap().contents;
        for path in [
            "channels/mod/spec.json",
            "channels/mod/recording.jsonl",
            "src/handlers/mod_channel.rs",
        ] {
            contents(path);
        }
        assert!(contents("src/hooks/bus.rs").contains("use crate::handlers::bus::Handlers;"));
        let main = contents("src/main.rs");
        assert!(main.contains("pub mod mod_channel;"), "{main}");
        assert!(main.contains("include_str!(\"../channels/mod/spec.json\")"), "{main}");
    }

    #[test]
    fn given_an_unusable_channel_name_when_generating_then_it_is_refused() {
        assert!(matches!(
            generate_channels_simulator(&channels_options(&["../x"])),
            Err(SimulatorError::ChannelName(_))
        ));
        assert!(matches!(
            generate_channels_simulator(&channels_options(&["a-b", "a_b"])),
            Err(SimulatorError::ChannelModule(..))
        ));
    }

    #[test]
    fn given_a_git_source_when_generating_then_both_dependencies_pin_the_revision() {
        let options = SimulatorOptions {
            name: "device".to_owned(),
            camazotz: CamazotzSource::Git {
                url: "https://git.example.invalid/camazotz.git".to_owned(),
                rev: "abc1234".to_owned(),
            },
            recording: String::new(),
            manifest: None,
        };
        let files = generate_simulator(&empty_spec(), &options).unwrap();
        let manifest = &files.iter().find(|f| f.path == "Cargo.toml").unwrap().contents;
        for krate in ["camazotz-sim", "camazotz-spec"] {
            let line = format!("{krate} = {{ git = \"https://git.example.invalid/camazotz.git\", rev = \"abc1234\"");
            assert!(manifest.contains(&line), "{manifest}");
        }
    }

    #[test]
    fn only_the_hooks_file_is_write_once_and_a_bad_name_is_refused() {
        let spec = empty_spec();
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
