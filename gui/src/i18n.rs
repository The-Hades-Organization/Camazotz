//! Os textos da interface em inglês e em português. Cada texto é uma mensagem inteira, com marcadores `{nome}` para
//! os valores, para a tradução poder mudar a ordem das palavras.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Pt,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Pt => "pt",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "en" => Some(Self::En),
            "pt" => Some(Self::Pt),
            _ => None,
        }
    }

    /// O idioma do ambiente (`LC_ALL`, `LC_MESSAGES`, `LANG`): português quando começa com `pt`, senão inglês.
    pub fn from_env() -> Self {
        ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .filter_map(|name| std::env::var(name).ok())
            .find(|value| !value.is_empty())
            .filter(|value| value.to_lowercase().starts_with("pt"))
            .map_or(Self::En, |_| Self::Pt)
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

pub fn set(lang: Lang) {
    CURRENT.store(lang as u8, Ordering::Relaxed);
}

pub fn current() -> Lang {
    if CURRENT.load(Ordering::Relaxed) == Lang::Pt as u8 {
        Lang::Pt
    } else {
        Lang::En
    }
}

/// O texto de `key` no idioma atual. Uma chave que a tabela não tem aparece como ela mesma, para ser vista e
/// corrigida; um teste confere que toda chave usada na interface existe.
pub fn tr(key: &str) -> &'static str {
    lookup(key, current()).unwrap_or_else(|| Box::leak(key.to_owned().into_boxed_str()))
}

/// O texto de `key` com cada `{nome}` trocado pelo valor.
///
/// `{name|singular|plural}` escolhe a forma pelo valor de `name`: a singular quando ele é 1, a plural nos outros
/// casos (0 inclusive, nos dois idiomas). Assim o texto se ajusta ao número sem "(s)" nem condição em quem chama.
pub fn trf(key: &str, values: &[(&str, &str)]) -> String {
    fill(tr(key), values)
}

fn fill(template: &str, values: &[(&str, &str)]) -> String {
    values.iter().fold(template.to_owned(), |text, (name, value)| {
        plural(&text, name, value).replace(&format!("{{{name}}}"), value)
    })
}

/// Troca cada `{name|singular|plural}` de `text` pela forma que `value` pede.
fn plural(text: &str, name: &str, value: &str) -> String {
    let open = format!("{{{name}|");
    let digits: String = value.chars().filter(char::is_ascii_digit).collect();
    let one = digits == "1";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(&open) {
        let Some(end) = rest[start..].find('}') else {
            break;
        };
        let forms = &rest[start + open.len()..start + end];
        let (singular, plural) = forms.split_once('|').unwrap_or((forms, forms));
        out.push_str(&rest[..start]);
        out.push_str(if one { singular } else { plural });
        rest = &rest[start + end + 1..];
    }
    out.push_str(rest);
    out
}

fn lookup(key: &str, lang: Lang) -> Option<&'static str> {
    TEXTS
        .iter()
        .find(|(k, _, _)| *k == key)
        .map(|(_, en, pt)| if lang == Lang::Pt { *pt } else { *en })
}

/// O nome de uma opção do simulador para mostrar; sem tradução, o nome longo em palavras.
pub fn option_label(name: &str) -> String {
    match lookup(&format!("opt.{name}"), current()) {
        Some(label) => label.to_owned(),
        None => {
            let words = name.replace('-', " ");
            let mut chars = words.chars();
            chars
                .next()
                .map(|first| first.to_uppercase().collect::<String>() + chars.as_str())
                .unwrap_or_default()
        }
    }
}

/// A ajuda de uma opção: a da tabela, ou a do simulador (em inglês) quando a tabela não a tem.
pub fn option_help(name: &str, simulator_help: &str) -> String {
    lookup(&format!("opt.{name}.help"), current())
        .map(str::to_owned)
        .unwrap_or_else(|| simulator_help.to_owned())
}

/// Os grupos das opções do simulador, na ordem da tela, com as opções de cada um.
pub const GROUPS: [(&str, &[&str]); 5] = [
    ("timing", &["timing", "seed"]),
    (
        "answers",
        &["state-policy", "loose-match", "password-file", "events", "filter"],
    ),
    (
        "identity",
        &[
            "serial",
            "mac",
            "identity-file",
            "identity-seed",
            "allow-captured-identity",
        ],
    ),
    ("records", &["state-dir", "log-detail", "stats"]),
    ("network", &["connect", "udp-retransmit-ms", "no-reconnect"]),
];

/// O grupo de uma opção; `other` para as que nenhum grupo lista.
pub fn group_of(name: &str) -> &'static str {
    GROUPS
        .iter()
        .find(|(_, names)| names.contains(&name))
        .map_or("other", |(group, _)| group)
}

/// Chave, inglês, português.
const TEXTS: &[(&str, &str, &str)] = &[
    // Barra lateral e geral.
    ("app.subtitle", "simulator manager", "gerenciador de simuladores"),
    ("nav.group", "Simulators", "Simuladores"),
    ("nav.build", "Build", "Compilar"),
    ("nav.run", "Run", "Executar"),
    ("nav.saved", "Saved configurations", "Configurações salvas"),
    ("nav.running", "Running", "Em execução"),
    ("machine.title", "This machine", "Esta máquina"),
    (
        "machine.instances",
        "{instances} {instances|instance|instances} in {runs} {runs|run|runs}",
        "{instances} {instances|instância|instâncias} em {runs} {runs|execução|execuções}",
    ),
    ("machine.cpu", "CPU {cpu}% of one core", "CPU {cpu}% de um núcleo"),
    ("machine.ram", "RAM {ram}", "RAM {ram}"),
    ("toggle.light", "Light", "Claro"),
    ("toggle.dark", "Dark", "Escuro"),
    (
        "toggle.theme.tip",
        "Switch between the light and the dark theme",
        "Alterna entre o tema claro e o escuro",
    ),
    ("notice.dismiss", "Dismiss", "Fechar"),
    ("agent.connected", "Agent link on", "Agente conectado"),
    (
        "agent.off",
        "Agent link off: another window has it",
        "Agente desligado: outra janela já está conectada",
    ),
    // Compilar.
    ("build.title", "Build", "Compilar"),
    (
        "build.subtitle",
        "Mark versions and build them in release. Building a built version again replaces its executable. Right-click \
         a version for more actions.",
        "Marque versões e compile em release. Compilar de novo uma versão já compilada troca o executável. Clique com \
         o botão direito numa versão para mais ações.",
    ),
    (
        "build.versions",
        "Versions (click to mark)",
        "Versões (clique para marcar)",
    ),
    (
        "build.legend",
        "✓ built · ◦ ready executable only · ✕ last build failed",
        "✓ compilada · ◦ só o executável pronto · ✕ o último build falhou",
    ),
    (
        "build.no_source",
        "No src/Cargo.toml: only the ready executable",
        "Sem src/Cargo.toml: só o executável pronto",
    ),
    ("build.rescan", "Rescan folder", "Reler pasta"),
    ("build.clear", "Clear selection", "Limpar seleção"),
    (
        "build.start",
        "Build {count} {count|version|versions}",
        "Compilar {count} {count|versão|versões}",
    ),
    ("build.queue", "Build queue", "Fila de builds"),
    (
        "build.queue.note",
        "one at a time · cargo build --release",
        "uma por vez · cargo build --release",
    ),
    ("build.clear_finished", "Clear finished", "Limpar concluídos"),
    ("build.state.queued", "Queued", "Na fila"),
    ("build.state.building", "Building", "Compilando"),
    ("build.state.done", "Built", "Compilada"),
    ("build.state.failed", "Failed", "Falhou"),
    (
        "build.empty",
        "No simulator packages in {root}. Start the interface with the folder as argument, or set CAMAZOTZ_SIMS_ROOT.",
        "Nenhum pacote de simulador em {root}. Abra a interface com a pasta como argumento ou defina CAMAZOTZ_SIMS_ROOT.",
    ),
    ("menu.mark", "Mark for build", "Marcar para compilar"),
    ("menu.unmark", "Unmark", "Desmarcar"),
    ("menu.build_now", "Build now", "Compilar agora"),
    ("menu.run", "Open in Run", "Abrir em Executar"),
    ("menu.copy_path", "Copy folder path", "Copiar caminho da pasta"),
    ("menu.delete_build", "Delete build…", "Excluir build…"),
    (
        "delete.title",
        "Delete the build of {version}?",
        "Excluir o build de {version}?",
    ),
    (
        "delete.body",
        "This removes {path} ({size}): the compiled executable and cargo's intermediate files. The source and any ready \
         executable in bin/ stay. You can build it again later.",
        "Isso apaga {path} ({size}): o executável compilado e os arquivos intermediários do cargo. O código-fonte e \
         um executável pronto em bin/ ficam. Dá para compilar de novo depois.",
    ),
    ("delete.confirm", "Delete build", "Excluir build"),
    ("delete.cancel", "Keep it", "Manter"),
    (
        "delete.done",
        "Deleted the build of {version} ({size} freed)",
        "Build de {version} excluído ({size} liberados)",
    ),
    ("copied.path", "Folder path copied", "Caminho da pasta copiado"),
    // Executar.
    ("run.title", "Run", "Executar"),
    (
        "run.pick",
        "Choose a version that has an executable (build it first).",
        "Escolha uma versão com executável (compile antes).",
    ),
    ("run.from", "{version} · from “{name}”", "{version} · de “{name}”"),
    ("run.simple", "Simple", "Simples"),
    ("run.advanced", "Advanced", "Avançado"),
    (
        "run.simple.tip",
        "Only the options most runs need",
        "Só as opções que a maioria das execuções usa",
    ),
    (
        "run.advanced.tip",
        "Every option of the simulator and of the package",
        "Todas as opções do simulador e do pacote",
    ),
    (
        "run.more",
        "Advanced shows {count} more {count|option|options}.",
        "O modo Avançado mostra mais {count} {count|opção|opções}.",
    ),
    ("run.copy", "Copy as command", "Copiar como comando"),
    ("run.name", "configuration name", "nome da configuração"),
    ("run.note", "note (optional)", "nota (opcional)"),
    ("run.save", "Save", "Salvar"),
    (
        "run.start",
        "Run {count} {count|instance|instances}",
        "Executar {count} {count|instância|instâncias}",
    ),
    (
        "run.no_version",
        "Choose a simulator version first.",
        "Escolha antes uma versão do simulador.",
    ),
    ("run.default", "Default: {value}", "Padrão: {value}"),
    ("run.no_default", "Off unless set", "Desligada se vazia"),
    (
        "run.several",
        "Several values: separate them with ;",
        "Vários valores: separe com ;",
    ),
    (
        "run.waiting",
        "{version} is being built; the run starts when the build ends",
        "{version} está compilando; a execução começa quando o build terminar",
    ),
    ("group.fleet", "Fleet", "Frota"),
    (
        "group.fleet.note",
        "How many devices and where they listen.",
        "Quantos dispositivos e onde eles escutam.",
    ),
    ("group.timing", "Timing and repetition", "Tempo e repetição"),
    (
        "group.timing.note",
        "How fast the devices answer, and how to repeat a run exactly.",
        "Com que rapidez os dispositivos respondem e como repetir uma execução igual.",
    ),
    (
        "group.answers",
        "How requests are answered",
        "Como os pedidos são respondidos",
    ),
    (
        "group.answers.note",
        "What a device does with requests the capture did not foresee.",
        "O que o dispositivo faz com pedidos que a captura não previu.",
    ),
    ("group.identity", "Device identity", "Identidade do dispositivo"),
    (
        "group.identity.note",
        "The serial and MAC each device reports.",
        "O serial e o MAC que cada dispositivo informa.",
    ),
    ("group.records", "State and logs", "Estado e logs"),
    (
        "group.records.note",
        "What is kept between runs and what the session log records.",
        "O que fica guardado entre execuções e o que o log da sessão registra.",
    ),
    ("group.network", "Network", "Rede"),
    (
        "group.network.note",
        "Connections the devices open and UDP retransmissions.",
        "Conexões que os dispositivos abrem e retransmissões UDP.",
    ),
    ("group.other", "Other options", "Outras opções"),
    (
        "group.other.note",
        "Options this simulator adds.",
        "Opções que este simulador acrescenta.",
    ),
    ("group.package", "Package options", "Opções do pacote"),
    (
        "group.package.note",
        "Settings this package declares in sims.toml, passed as environment variables.",
        "Ajustes que este pacote declara no sims.toml, passados como variáveis de ambiente.",
    ),
    (
        "group.package.none",
        "This package declares no options of its own (sims.toml).",
        "Este pacote não declara opções próprias (sims.toml).",
    ),
    ("field.instances", "Instances", "Instâncias"),
    ("field.instances.hint", "1 to 4,294,967,295", "De 1 a 4.294.967.295"),
    (
        "field.instances.help",
        "How many devices this process simulates. Each one has its own identity, state and port.",
        "Quantos dispositivos este processo simula. Cada um tem identidade, estado e porta próprios.",
    ),
    ("field.listen", "First address", "Primeiro endereço"),
    (
        "field.listen.hint",
        "IP and port, such as 127.0.0.1:20000",
        "IP e porta, como 127.0.0.1:20000",
    ),
    (
        "field.listen.help",
        "Where the first device listens. The next ones take the following ports; when the ports run out (65535), they \
         continue on the next IP from the same port.",
        "Onde o primeiro dispositivo escuta. Os seguintes pegam as portas seguintes; quando as portas acabam (65535), \
         seguem no próximo IP a partir da mesma porta.",
    ),
    (
        "field.separate",
        "Separate ports per channel",
        "Portas separadas por canal",
    ),
    ("field.separate.hint", "Channels: {channels}", "Canais: {channels}"),
    (
        "field.separate.help",
        "Off: every channel answers on each device's port. On: each channel gets its own block of ports, one after the \
         other.",
        "Desligado: todos os canais respondem na porta de cada dispositivo. Ligado: cada canal ganha um bloco próprio \
         de portas, um depois do outro.",
    ),
    ("help.more", "What is this?", "O que é isto?"),
    // Prévia.
    ("preview.addresses", "Addresses", "Endereços"),
    (
        "preview.conflicts",
        "Already in use by a running fleet",
        "Já em uso por uma frota em execução",
    ),
    (
        "preview.changes",
        "Changes from the defaults",
        "Mudanças em relação ao padrão",
    ),
    ("preview.defaults", "Everything at the defaults.", "Tudo no padrão."),
    ("preview.option", "Option", "Opção"),
    ("preview.default", "Default", "Padrão"),
    ("preview.value", "Value", "Valor"),
    // Configurações salvas.
    ("saved.title", "Saved configurations", "Configurações salvas"),
    (
        "saved.subtitle",
        "Each one keeps a version and its run settings. Edit loads it into the Run screen.",
        "Cada uma guarda uma versão e os ajustes da execução. Editar abre a configuração na tela Executar.",
    ),
    (
        "saved.empty",
        "Nothing saved yet. Save a configuration from the Run screen.",
        "Nada salvo ainda. Salve uma configuração na tela Executar.",
    ),
    ("saved.no_note", "no note", "sem nota"),
    ("saved.delete", "Delete", "Excluir"),
    ("saved.edit", "Edit", "Editar"),
    ("saved.run", "Run", "Executar"),
    ("saved.deleted", "Deleted “{name}”", "“{name}” excluída"),
    ("saved.saved", "Saved “{name}”", "“{name}” salva"),
    (
        "saved.delete.title",
        "Delete the configuration “{name}”?",
        "Excluir a configuração “{name}”?",
    ),
    (
        "saved.delete.body",
        "Running fleets started from it keep running. This cannot be undone.",
        "Frotas em execução iniciadas a partir dela continuam rodando. Não dá para desfazer.",
    ),
    ("saved.delete.confirm", "Delete configuration", "Excluir configuração"),
    // Em execução.
    ("running.title", "Running", "Em execução"),
    (
        "running.subtitle",
        "CPU is the process's share of one core over the last second; RAM is resident memory.",
        "CPU é a fatia de um núcleo que o processo usou no último segundo; RAM é a memória residente.",
    ),
    (
        "running.empty",
        "Nothing running. Start a fleet from the Run screen.",
        "Nada em execução. Inicie uma frota na tela Executar.",
    ),
    (
        "running.select",
        "Select a run to see its output.",
        "Escolha uma execução para ver a saída.",
    ),
    ("running.output", "Output", "Saída"),
    ("running.copy_path", "Copy the folder path", "Copiar o caminho da pasta"),
    ("running.path_copied", "Folder path copied", "Caminho da pasta copiado"),
    ("running.remove_exited", "Remove exited", "Remover encerradas"),
    ("running.stop_all", "Stop all", "Parar todas"),
    ("running.stop", "Stop", "Parar"),
    ("running.remove", "Remove", "Remover"),
    ("running.alive", "Running", "Rodando"),
    ("running.exited", "Exited", "Encerrada"),
    ("running.col.run", "Run", "Execução"),
    ("running.col.instances", "Instances", "Instâncias"),
    ("running.col.addresses", "Addresses", "Endereços"),
    ("running.col.up", "Up", "Ativa há"),
    ("running.col.state", "State", "Estado"),
    (
        "running.started",
        "Started {id} ({count} instances)",
        "{id} iniciada ({count} instâncias)",
    ),
    (
        "running.stopped",
        "Stopped {count} {count|run|runs}",
        "{count} {count|execução parada|execuções paradas}",
    ),
    (
        "running.removed",
        "Removed {count} exited {count|run|runs}",
        "{count} {count|execução encerrada removida|execuções encerradas removidas}",
    ),
    (
        "running.stop_all.title",
        "Stop {count} running {count|fleet|fleets}?",
        "Parar {count} {count|frota em execução|frotas em execução}?",
    ),
    (
        "running.stop_all.body",
        "Each process gets an interrupt and is killed after 5 s if it does not exit. Their logs stay on disk.",
        "Cada processo recebe uma interrupção e é encerrado à força depois de 5 s se não sair. Os logs ficam no disco.",
    ),
    ("running.stop_all.confirm", "Stop all fleets", "Parar todas as frotas"),
    ("common.cancel", "Cancel", "Cancelar"),
    ("common.copied", "Command copied", "Comando copiado"),
    ("build.package", "Package", "Pacote"),
    ("build.newest", "Newest built", "Mais nova compilada"),
    ("switch.on", "On", "Ligado"),
    ("switch.off", "Off", "Desligado"),
    ("saved.col.name", "Name", "Nome"),
    ("saved.col.simulator", "Simulator", "Simulador"),
    ("saved.col.changes", "Changes", "Mudanças"),
    // Introdução.
    ("intro.step", "Step {step} of {total}", "Passo {step} de {total}"),
    ("intro.skip", "Skip", "Pular"),
    ("intro.back", "Back", "Voltar"),
    ("intro.next", "Next", "Próximo"),
    ("intro.done", "Start building", "Começar a compilar"),
    ("intro.never", "Don't show this again", "Não mostrar novamente"),
    (
        "intro.1.title",
        "Run fleets of device simulators",
        "Rode frotas de simuladores de dispositivos",
    ),
    (
        "intro.1.body",
        "This window builds the simulators in this folder, starts as many devices as you need, and shows what each \
         fleet is using. Four steps, about a minute.",
        "Esta janela compila os simuladores desta pasta, inicia quantos dispositivos você precisar e mostra o que cada \
         frota está consumindo. Quatro passos, cerca de um minuto.",
    ),
    ("intro.2.title", "1. Build a version", "1. Compile uma versão"),
    (
        "intro.2.body",
        "In Build, click the versions you want and press Build. They build one at a time and ✓ marks the ones ready to \
         run. Right-click a version to build it now, open it in Run or delete its build.",
        "Em Compilar, clique nas versões que quer e aperte Compilar. Elas compilam uma por vez, e o ✓ marca as prontas \
         para rodar. Clique com o botão direito numa versão para compilar na hora, abrir em Executar ou excluir o build.",
    ),
    ("intro.3.title", "2. Set up and run", "2. Configure e execute"),
    (
        "intro.3.body",
        "In Run, pick a version, the number of instances and the first address; the panel beside the form shows the \
         addresses each device will take. Simple shows the usual options, Advanced shows all of them. Hover the ? next to \
         a field to see what it does.",
        "Em Executar, escolha a versão, o número de instâncias e o primeiro endereço; o painel ao lado do formulário \
         mostra os endereços que cada dispositivo vai usar. Simples mostra as opções mais usadas, Avançado mostra todas. \
         Passe o mouse no ? ao lado de um campo para ver o que ele faz.",
    ),
    ("intro.4.title", "3. Save, watch and stop", "3. Salve, acompanhe e pare"),
    (
        "intro.4.body",
        "Save a configuration under a name to run it again later from Saved configurations. Running lists each fleet with \
         its CPU and memory, its output, and Stop. A Claude agent in a terminal can do all of this through the MCP \
         server (camazotz sims mcp), and you see it happen here.",
        "Salve uma configuração com um nome para rodar de novo depois em Configurações salvas. Em execução lista cada \
         frota com CPU e memória, a saída e o botão Parar. Um agente Claude no terminal pode fazer tudo isso pelo \
         servidor MCP (camazotz sims mcp), e você acompanha aqui.",
    ),
    ("nav.settings", "Settings", "Ajustes"),
    ("settings.title", "Settings", "Ajustes"),
    (
        "settings.subtitle",
        "How this window looks and behaves. Kept for the next time it opens.",
        "Como esta janela aparece e se comporta. Fica guardado para a próxima vez que ela abrir.",
    ),
    ("settings.language", "Language", "Idioma"),
    (
        "settings.language.note",
        "The language of every screen.",
        "O idioma de todas as telas.",
    ),
    ("settings.theme", "Theme", "Tema"),
    (
        "settings.theme.note",
        "Light or dark. The quick switch in the sidebar does the same.",
        "Claro ou escuro. A troca rápida na barra lateral faz o mesmo.",
    ),
    ("settings.motion", "Moving background", "Fundo animado"),
    (
        "settings.motion.note",
        "The sonar arcs behind the screens. It already pauses when the window is not in focus; off, it uses no CPU at all.",
        "Os arcos de sonar atrás das telas. Ele já pausa quando a janela não está em foco; desligado, não usa CPU nenhuma.",
    ),
    ("settings.intro", "Introduction at startup", "Introdução ao abrir"),
    (
        "settings.intro.note",
        "Shows the four-step tour each time the window opens.",
        "Mostra o passo a passo de quatro etapas toda vez que a janela abre.",
    ),
    ("settings.intro.show", "Show now", "Mostrar agora"),
    ("settings.agent", "Agent link", "Ligação com o agente"),
    (
        "settings.agent.note",
        "A Claude agent in a terminal drives this window through the MCP server: builds, runs and the Run form show here as it works. Socket: {socket}",
        "Um agente Claude no terminal conduz esta janela pelo servidor MCP: builds, execuções e o formulário de Executar aparecem aqui enquanto ele trabalha. Socket: {socket}",
    ),
    (
        "settings.agent.copy",
        "Copy setup command",
        "Copiar comando de configuração",
    ),
    (
        "settings.agent.copied",
        "Command copied: paste it in a terminal to register the MCP server with Claude Code",
        "Comando copiado: cole num terminal para registrar o servidor MCP no Claude Code",
    ),
    (
        "version.latest.unbuilt",
        "The newest version of this package; build it on Build to run it",
        "A versão mais nova deste pacote; compile em Compilar para executá-la",
    ),
    (
        "version.ready",
        "Built and ready to run",
        "Compilada e pronta para executar",
    ),
    (
        "version.unbuilt",
        "Not built yet: build it on Build to run it",
        "Ainda não compilada: compile em Compilar para executá-la",
    ),
    ("run.simulator", "Simulator", "Simulador"),
    (
        "ports.checking",
        "Checking the ports on this machine…",
        "Verificando as portas desta máquina…",
    ),
    (
        "ports.free",
        "Every address is free on this machine",
        "Todos os endereços estão livres nesta máquina",
    ),
    (
        "ports.in_use",
        "{count} {count|address is|addresses are} already taken by other programs on this machine, starting at {first}. The fleet would fail with \"address already in use\".",
        "{count} {count|endereço já ocupado|endereços já ocupados} por outros programas nesta máquina, a partir de {first}. A frota falharia com \"address already in use\".",
    ),
    (
        "ports.ephemeral",
        "The range enters the system's ephemeral ports ({low}–{high}): outgoing connections can take any of them at any moment. Prefer a range below {low}.",
        "A faixa entra nas portas efêmeras do sistema ({low}–{high}): conexões de saída podem tomar qualquer uma delas a qualquer momento. Prefira uma faixa abaixo de {low}.",
    ),
    ("ports.use", "Start at {listen}", "Começar em {listen}"),
    (
        "ports.use.tip",
        "Moves the first address to a range where the whole fleet is free",
        "Move o primeiro endereço para uma faixa em que a frota inteira está livre",
    ),
    (
        "ports.applied",
        "First address changed to {listen}",
        "Primeiro endereço trocado para {listen}",
    ),
    (
        "ports.no_fix",
        "No free range fits this fleet: choose another first address or fewer instances.",
        "Nenhuma faixa livre comporta esta frota: escolha outro primeiro endereço ou menos instâncias.",
    ),
    ("run.version", "Version", "Versão"),
    (
        "run.package.tip",
        "{ready} of {total} {total|version|versions} built",
        "{ready} de {total} {total|versão compilada|versões compiladas}",
    ),
    (
        "version.latest.tip",
        "The newest version of this package",
        "A versão mais nova deste pacote",
    ),
    (
        "intro.demo.prompt",
        "build the cameras of v0.5.0 and run 1,000 from 127.0.0.1:41000 with seed 42",
        "compila as câmeras da v0.5.0 e roda 1.000 a partir de 127.0.0.1:41000 com semente 42",
    ),
    (
        "intro.demo.done",
        "cameras-1k running · 1,000 instances",
        "cameras-1k rodando · 1.000 instâncias",
    ),
    // Opções do simulador: nome e ajuda.
    ("opt.timing", "Timing", "Ritmo"),
    (
        "opt.timing.help",
        "How closely the devices follow the timing of the capture. recorded: same response delays, rhythm of the \
         messages they start, silences and reconnections. none: answer as fast as possible. scaled:F: F times the \
         recorded durations (scaled:2 is twice as slow).",
        "Quanto os dispositivos seguem o tempo da captura. recorded: mesmos atrasos de resposta, ritmo das mensagens \
         que eles iniciam, silêncios e reconexões. none: responder o mais rápido possível. scaled:F: F vezes as \
         durações gravadas (scaled:2 é duas vezes mais lento).",
    ),
    ("opt.seed", "Seed", "Semente"),
    (
        "opt.seed.help",
        "Number behind the small timing variations. The same seed repeats a run exactly; leave it empty to draw a new \
         one, which the log prints.",
        "Número que define as pequenas variações de tempo. A mesma semente repete uma execução igual; deixe vazio \
         para sortear uma nova, que o log mostra.",
    ),
    ("opt.state-policy", "Unexpected requests", "Pedidos fora de hora"),
    (
        "opt.state-policy.help",
        "What a device does with a request its state machine does not expect at that moment. lenient: answers as \
         recorded and logs the deviation. strict: does not answer, logs it, and waits for the handshake and \
         authentication.",
        "O que o dispositivo faz com um pedido que a máquina de estados dele não espera naquele momento. lenient: \
         responde como na gravação e registra o desvio. strict: não responde, registra e espera o handshake e a \
         autenticação.",
    ),
    (
        "opt.loose-match",
        "Answer similar requests",
        "Responder pedidos parecidos",
    ),
    (
        "opt.loose-match.help",
        "When a known type of request matches nothing recorded, answer with the response of the closest recorded \
         request instead of staying silent. Turn it on for clients other than the recorded one. A wrong password is \
         still refused.",
        "Quando um pedido de tipo conhecido não bate com nada gravado, responde com a resposta do pedido gravado mais \
         parecido, em vez de ficar em silêncio. Ligue para clientes diferentes do gravado. Senha errada continua \
         recusada.",
    ),
    ("opt.password-file", "Password file", "Arquivo de senha"),
    (
        "opt.password-file.help",
        "File whose first line is the client's password. With it, the device checks password digests and refuses a \
         wrong one as the recording does. Prefix with CHANNEL= to apply to one channel.",
        "Arquivo cuja primeira linha é a senha do cliente. Com ele, o dispositivo confere os digests de senha e recusa \
         a errada como na gravação. Use o prefixo CANAL= para valer em um canal só.",
    ),
    ("opt.events", "Scripted events", "Eventos roteirizados"),
    (
        "opt.events.help",
        "File (TOML, or JSON ending in .json) with messages the device sends on its own, such as alarms. Prefix with \
         CHANNEL= to apply to one channel.",
        "Arquivo (TOML, ou JSON terminado em .json) com mensagens que o dispositivo envia por conta própria, como \
         alarmes. Use o prefixo CANAL= para valer em um canal só.",
    ),
    ("opt.filter", "Packet filter", "Filtro de pacotes"),
    (
        "opt.filter.help",
        "Use only the captured packets that match: ip=ADDRESS, port=PORT, transport=tcp or udp. Several terms of \
         different kinds must all match; terms of the same kind are alternatives.",
        "Usa só os pacotes capturados que batem: ip=ENDEREÇO, port=PORTA, transport=tcp ou udp. Termos de tipos \
         diferentes precisam bater todos; termos do mesmo tipo são alternativas.",
    ),
    ("opt.serial", "Serial", "Serial"),
    (
        "opt.serial.help",
        "Serial number the device reports instead of the recorded one. Same length as the recorded serial.",
        "Número de série que o dispositivo informa no lugar do gravado. Mesmo tamanho do serial gravado.",
    ),
    ("opt.mac", "MAC address", "Endereço MAC"),
    (
        "opt.mac.help",
        "MAC address the device reports instead of the recorded one: 12 hex digits, any separator.",
        "Endereço MAC que o dispositivo informa no lugar do gravado: 12 dígitos hexadecimais, com qualquer separador.",
    ),
    ("opt.identity-file", "Identity file", "Arquivo de identidades"),
    (
        "opt.identity-file.help",
        "JSON file with one identity ({\"serial\": …, \"mac\": …}) or a list of them, one per instance.",
        "Arquivo JSON com uma identidade ({\"serial\": …, \"mac\": …}) ou uma lista delas, uma por instância.",
    ),
    ("opt.identity-seed", "Identity seed", "Semente da identidade"),
    (
        "opt.identity-seed.help",
        "Number behind the fictitious serial and MAC made up for what no identity gives. The same number gives the same \
         identities.",
        "Número que define o serial e o MAC fictícios criados para o que nenhuma identidade informa. O mesmo número dá \
         as mesmas identidades.",
    ),
    (
        "opt.allow-captured-identity",
        "Allow captured identity",
        "Permitir identidade capturada",
    ),
    (
        "opt.allow-captured-identity.help",
        "Let the device report an identifier seen in the capture. Off, it replaces them with fictitious ones.",
        "Deixa o dispositivo informar um identificador visto na captura. Desligado, ele troca por identificadores \
         fictícios.",
    ),
    ("opt.state-dir", "State folder", "Pasta de estado"),
    (
        "opt.state-dir.help",
        "Folder that keeps each device's data between runs, one editable JSON file per device. Empty: the state lives \
         in memory and is lost when the run stops.",
        "Pasta que guarda os dados de cada dispositivo entre execuções, um arquivo JSON editável por dispositivo. \
         Vazia: o estado fica na memória e se perde quando a execução para.",
    ),
    ("opt.log-detail", "Log detail", "Detalhe do log"),
    (
        "opt.log-detail.help",
        "How much the session log keeps. full: every message with its bytes. sessions: no messages, only seeds, \
         session ends, deviations, notes, errors and stats. errors: only errors, notes and stats.",
        "Quanto o log da sessão guarda. full: cada mensagem com seus bytes. sessions: sem mensagens, só sementes, fins \
         de sessão, desvios, notas, erros e estatísticas. errors: só erros, notas e estatísticas.",
    ),
    ("opt.stats", "Statistics every (s)", "Estatísticas a cada (s)"),
    (
        "opt.stats.help",
        "Every this many seconds (1 to 3600), write the counts of the period to the session log: messages in and out, \
         unanswered requests, errors and sessions.",
        "A cada tantos segundos (de 1 a 3600), grava no log da sessão as contagens do período: mensagens recebidas e \
         enviadas, pedidos sem resposta, erros e sessões.",
    ),
    ("opt.connect", "Connect to", "Conectar em"),
    (
        "opt.connect.help",
        "For devices that dial out: the server address they connect to. Prefix with CHANNEL= to apply to one channel.",
        "Para dispositivos que discam: o endereço do servidor ao qual eles se conectam. Use o prefixo CANAL= para valer \
         em um canal só.",
    ),
    (
        "opt.udp-retransmit-ms",
        "UDP retransmission window (ms)",
        "Janela de retransmissão UDP (ms)",
    ),
    (
        "opt.udp-retransmit-ms.help",
        "A repeated UDP request within this many milliseconds is a retransmission and gets the same response. Empty: \
         twice the recorded response time, never under 1 s.",
        "Um pedido UDP repetido dentro deste tanto de milissegundos é uma retransmissão e recebe a mesma resposta. \
         Vazio: o dobro do tempo de resposta gravado, nunca menos de 1 s.",
    ),
    ("opt.no-reconnect", "Do not reconnect", "Não reconectar"),
    (
        "opt.no-reconnect.help",
        "For devices that dial out: stay disconnected when the connection ends. Off, they dial again after the \
         recorded delay.",
        "Para dispositivos que discam: ficam desconectados quando a conexão termina. Desligado, discam de novo depois \
         do atraso gravado.",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn markers(text: &str) -> Vec<&str> {
        let mut found: Vec<&str> = text
            .split('{')
            .skip(1)
            .filter_map(|rest| rest.split_once('}').map(|(name, _)| name))
            .map(|name| name.split('|').next().unwrap_or(name))
            .filter(|name| name.chars().all(|c| c.is_ascii_lowercase()))
            .collect();
        found.sort_unstable();
        found
    }

    #[test]
    fn given_the_table_when_checking_then_keys_are_unique_both_languages_exist_and_markers_match() {
        let mut keys: Vec<&str> = TEXTS.iter().map(|(key, _, _)| *key).collect();
        keys.sort_unstable();
        let total = keys.len();
        keys.dedup();
        assert_eq!(keys.len(), total, "duplicate keys");
        for (key, en, pt) in TEXTS {
            assert!(!en.is_empty() && !pt.is_empty(), "{key}");
            assert_eq!(markers(en), markers(pt), "{key}");
        }
    }

    #[test]
    fn given_the_interface_source_when_reading_every_tr_call_then_the_table_has_the_key() {
        let source = include_str!("app.rs");
        for (index, _) in source.match_indices("tr(\"") {
            let rest = &source[index + 4..];
            let key = &rest[..rest.find('"').unwrap()];
            assert!(lookup(key, Lang::En).is_some(), "missing key {key}");
        }
        for (index, _) in source.match_indices("trf(\"") {
            let rest = &source[index + 5..];
            let key = &rest[..rest.find('"').unwrap()];
            assert!(lookup(key, Lang::En).is_some(), "missing key {key}");
        }
    }

    #[test]
    fn given_every_grouped_option_when_looking_up_then_it_has_a_label_and_help_in_both_languages() {
        for (group, names) in GROUPS {
            assert!(lookup(&format!("group.{group}"), Lang::Pt).is_some(), "{group}");
            for name in names {
                for lang in [Lang::En, Lang::Pt] {
                    assert!(lookup(&format!("opt.{name}"), lang).is_some(), "{name}");
                    assert!(lookup(&format!("opt.{name}.help"), lang).is_some(), "{name}");
                }
            }
        }
    }

    #[test]
    fn given_a_plural_marker_when_filling_then_the_form_follows_the_number() {
        let template = "{count} {count|instância|instâncias} em {runs} {runs|execução|execuções}";
        assert_eq!(
            fill(template, &[("count", "1"), ("runs", "2")]),
            "1 instância em 2 execuções"
        );
        assert_eq!(
            fill(template, &[("count", "10.000"), ("runs", "1")]),
            "10.000 instâncias em 1 execução"
        );
        assert_eq!(
            fill("Parar {count} {count|frota|frotas}?", &[("count", "3")]),
            "Parar 3 frotas?"
        );
    }

    #[test]
    fn given_a_template_when_filling_then_values_go_in_and_unknown_options_get_a_readable_name() {
        assert_eq!(
            lookup("build.start", Lang::Pt),
            Some("Compilar {count} {count|versão|versões}")
        );
        set(Lang::En);
        assert_eq!(trf("build.start", &[("count", "3")]), "Build 3 versions");
        assert_eq!(trf("build.start", &[("count", "1")]), "Build 1 version");
        assert_eq!(trf("build.start", &[("count", "0")]), "Build 0 versions");
        assert_eq!(option_label("udp-idle-ms-x"), "Udp idle ms x");
        assert_eq!(group_of("seed"), "timing");
        assert_eq!(group_of("brand-new"), "other");
    }
}
