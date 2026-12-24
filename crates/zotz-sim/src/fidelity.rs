//! Relatório de fidelidade por nível (N0 a N4): o que cada nível acerta, por tipo de mensagem e no total, e a
//! comparação com uma execução anterior (baseline). A medida em si está em `fidelity_measure` (simulador contra a
//! gravação) e `fidelity_peers` (dois alvos).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::diff_compare::{Divergence, Warning};

/// Quantos itens de cada lista o texto mostra; o `--json` traz tudo.
const SHOWN_ITEMS: usize = 10;
/// Variação de porcentagem abaixo da qual duas execuções contam como iguais (ruído de arredondamento).
const SAME_EPSILON: f64 = 0.05;
/// Nome do "tipo" dos pedidos que nenhum tipo da especificação explica.
pub const UNMATCHED_TYPE: &str = "<unmatched>";

/// Os níveis medidos. N5 nunca é inferido, então não tem medida.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    N0,
    N1,
    N2,
    N3,
    N4,
}

impl Level {
    pub const ALL: [Self; 5] = [Self::N0, Self::N1, Self::N2, Self::N3, Self::N4];

    pub fn label(self) -> &'static str {
        match self {
            Self::N0 => "N0",
            Self::N1 => "N1",
            Self::N2 => "N2",
            Self::N3 => "N3",
            Self::N4 => "N4",
        }
    }

    /// O que o nível confere, em uma linha.
    pub fn describes(self) -> &'static str {
        match self {
            Self::N0 => "response identical to the recorded one",
            Self::N1 => "response equivalent field by field (dynamic fields checked by their rule)",
            Self::N2 => "request accepted by the state machine",
            Self::N3 => "read returns what was written",
            Self::N4 => "spontaneous messages at the recorded rhythm",
        }
    }
}

/// Quanto de um nível se aplica e quanto passou.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Score {
    /// Mensagens a que o nível se aplica (zero: o nível não se mede neste caso).
    pub applicable: usize,
    pub passed: usize,
    /// Ausente quando `applicable` é zero.
    pub percent: Option<f64>,
}

impl Score {
    pub(crate) fn of(applicable: usize, passed: usize) -> Self {
        Self {
            applicable,
            passed,
            percent: (applicable > 0).then_some(passed as f64 * 100.0 / applicable as f64),
        }
    }
}

/// Uma nota por nível.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Levels {
    pub n0: Score,
    pub n1: Score,
    pub n2: Score,
    pub n3: Score,
    pub n4: Score,
}

impl Levels {
    pub fn get(&self, level: Level) -> Score {
        match level {
            Level::N0 => self.n0,
            Level::N1 => self.n1,
            Level::N2 => self.n2,
            Level::N3 => self.n3,
            Level::N4 => self.n4,
        }
    }

    fn slot(&mut self, level: Level) -> &mut Score {
        match level {
            Level::N0 => &mut self.n0,
            Level::N1 => &mut self.n1,
            Level::N2 => &mut self.n2,
            Level::N3 => &mut self.n3,
            Level::N4 => &mut self.n4,
        }
    }
}

/// A nota de um tipo de mensagem.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypeFidelity {
    pub message_type: String,
    pub levels: Levels,
}

/// Pedido que a máquina de estados não esperava no estado em que chegou.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StateDeviationNote {
    pub exchange: usize,
    pub message_type: String,
    pub state: String,
    pub kind: String,
}

/// Resposta que o simulador deu por replay em vez do nível mais alto, e por quê.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FallbackNote {
    pub message_type: String,
    pub reason: String,
    pub count: usize,
}

/// Ritmo de um tipo de mensagem espontânea: gravado contra simulado.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RhythmNote {
    pub message_type: String,
    pub recorded_count: usize,
    pub simulated_count: usize,
    /// Intervalo médio entre mensagens (ou, com uma só, o instante da primeira), em milissegundos.
    pub recorded_ms: Option<f64>,
    pub simulated_ms: Option<f64>,
    pub within_tolerance: bool,
}

/// Placar de um tipo de pedido na métrica `request_keyed`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyedType {
    pub message_type: String,
    pub score: Score,
}

/// "Resposta para o pedido certo": os pedidos gravados reapresentados em ordem embaralhada, e quantas respostas do
/// simulador têm o corpo e a forma da resposta gravada para aquele mesmo pedido. Fica fora dos níveis N0 a N4 e do
/// `--min-percent`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestKeyed {
    /// Semente da ordem embaralhada.
    pub seed: u64,
    pub total: Score,
    pub by_type: Vec<KeyedType>,
}

/// De onde vêm as respostas medidas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// O simulador em processo contra a conversa gravada.
    Simulator,
    /// Dois alvos reais: o primeiro é a referência.
    Targets,
}

/// Resultado da medida de fidelidade, serializável em JSON.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FidelityReport {
    pub mode: Mode,
    /// Pedidos enviados (trocas).
    pub exchanges: usize,
    /// Trocas sem resposta gravada a que o simulador também não respondeu: não há o que comparar, então ficam fora do
    /// denominador de N0 e N1 em vez de contar como acerto.
    pub unpaired: usize,
    /// Trocas cujo pedido nenhum tipo da especificação explica: contam como falha em N0 e N1.
    pub unclassified: usize,
    pub total: Levels,
    pub by_type: Vec<TypeFidelity>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub state_deviations: Vec<StateDeviationNote>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<FallbackNote>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rhythm: Vec<RhythmNote>,
    /// Só na medida do simulador contra uma gravação com respostas pareáveis.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_keyed: Option<RequestKeyed>,
    /// Divergências de campo que tiraram respostas do N1.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub divergences: Vec<Divergence>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<Warning>,
    /// O que não foi medido e por quê.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comparison: Option<Comparison>,
}

impl FidelityReport {
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Compara com a execução anterior e guarda o resultado no relatório.
    pub fn compared_to(mut self, baseline: &Baseline) -> Self {
        self.comparison = Some(compare(&self, baseline));
        self
    }

    /// A menor nota entre os níveis N1 a N4 que se aplicam; `None` quando nenhum se aplica. O N0 fica de fora porque
    /// campo dinâmico recalculado muda os bytes sem estragar a resposta.
    pub fn lowest_percent(&self) -> Option<f64> {
        [Level::N1, Level::N2, Level::N3, Level::N4]
            .into_iter()
            .filter_map(|level| self.total.get(level).percent)
            .reduce(f64::min)
    }

    /// Nenhum nível se aplicou a nada: não há o que dizer sobre a fidelidade.
    pub fn nothing_measured(&self) -> bool {
        Level::ALL.iter().all(|level| self.total.get(*level).applicable == 0)
    }

    /// Nenhuma troca de pedido e resposta foi medida (N0 e N1 não se aplicaram).
    pub fn no_exchange_measured(&self) -> bool {
        self.total.n0.applicable == 0 && self.total.n1.applicable == 0
    }

    /// Por que o nível não foi medido, quando o relatório diz.
    fn not_measured_reason(&self, level: Level) -> Option<&str> {
        let prefix = format!("{} not measured: ", level.label());
        self.notes.iter().find_map(|note| note.strip_prefix(prefix.as_str()))
    }

    /// Algum nível do total caiu em relação à execução anterior.
    pub fn regressed(&self) -> bool {
        self.comparison
            .as_ref()
            .is_some_and(|comparison| comparison.regressions > 0)
    }

    /// O relatório em Markdown, com a comparação quando há.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let source = match self.mode {
            Mode::Simulator => "simulator against the recording",
            Mode::Targets => "reference against candidate target",
        };
        let _ = writeln!(out, "# Fidelity report\n\n{} exchange(s), {source}.", self.exchanges);
        if self.no_exchange_measured() {
            let _ = writeln!(
                out,
                "\nWarning: no request/response exchange was measured, so N0 and N1 say nothing about this case."
            );
        }
        if self.unclassified > 0 {
            let _ = writeln!(
                out,
                "\n{} exchange(s) had no message type and count as failed in N0 and N1.",
                self.unclassified
            );
        }
        if self.unpaired > 0 {
            let _ = writeln!(
                out,
                "\n{} exchange(s) had no recorded response and no simulated one; they are left out of N0 and N1.",
                self.unpaired
            );
        }
        out.push('\n');
        let _ = writeln!(
            out,
            "## By level\n\n| Level | Check | Passed | Share |\n|---|---|---|---|"
        );
        for level in Level::ALL {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                level.label(),
                level.describes(),
                counts(self.total.get(level)),
                self.share_text(level)
            );
        }
        if !self.by_type.is_empty() {
            let _ = writeln!(
                out,
                "\n## By message type\n\n| Type | N0 | N1 | N2 | N3 | N4 |\n|---|---|---|---|---|---|"
            );
            for entry in &self.by_type {
                let cells: Vec<String> = Level::ALL.iter().map(|level| cell(entry.levels.get(*level))).collect();
                let _ = writeln!(out, "| {} | {} |", entry.message_type, cells.join(" | "));
            }
        }
        match &self.request_keyed {
            Some(keyed) => keyed.write_markdown(&mut out),
            None => {
                let reason = self.not_measured_reason_keyed();
                let _ = writeln!(
                    out,
                    "\n## Response for the right request (`request_keyed`)\n\nNot measured: {reason}."
                );
            }
        }
        self.write_details(&mut out);
        if let Some(comparison) = &self.comparison {
            comparison.write_markdown(&mut out);
        }
        out
    }

    /// A fatia de um nível; o que não se mediu diz "not measured" e o motivo, em vez de um "n/a" mudo.
    fn share_text(&self, level: Level) -> String {
        match self.total.get(level).percent {
            Some(percent) => format!("{percent:.1}%"),
            None => format!(
                "not measured ({})",
                self.not_measured_reason(level).unwrap_or("nothing to compare")
            ),
        }
    }

    fn not_measured_reason_keyed(&self) -> &str {
        self.notes
            .iter()
            .find_map(|note| note.strip_prefix("request_keyed not measured: "))
            .unwrap_or("nothing to compare")
    }

    fn write_details(&self, out: &mut String) {
        if !self.state_deviations.is_empty() {
            let _ = writeln!(out, "\n## State deviations ({})\n", self.state_deviations.len());
            for note in self.state_deviations.iter().take(SHOWN_ITEMS) {
                let _ = writeln!(
                    out,
                    "- #{} `{}` in state `{}`: {}",
                    note.exchange, note.message_type, note.state, note.kind
                );
            }
        }
        if !self.divergences.is_empty() {
            let _ = writeln!(
                out,
                "\n## Field divergences ({} of {} shown)\n",
                self.divergences.len().min(SHOWN_ITEMS),
                self.divergences.len()
            );
            for divergence in self.divergences.iter().take(SHOWN_ITEMS) {
                let _ = writeln!(
                    out,
                    "- #{} `{}`.`{}` ({:?}){}",
                    divergence.exchange,
                    divergence.message_type.as_deref().unwrap_or("?"),
                    divergence.field,
                    divergence.kind,
                    divergence
                        .detail
                        .as_deref()
                        .map(|detail| format!(": {detail}"))
                        .unwrap_or_default()
                );
            }
        }
        if !self.rhythm.is_empty() {
            let _ = writeln!(
                out,
                "\n## Spontaneous messages (N4)\n\n| Type | Recorded | Simulated | Recorded ms | Simulated ms | Within tolerance |\n|---|---|---|---|---|---|"
            );
            for note in &self.rhythm {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} | {} | {} | {} |",
                    note.message_type,
                    note.recorded_count,
                    note.simulated_count,
                    millis_text(note.recorded_ms),
                    millis_text(note.simulated_ms),
                    if note.within_tolerance { "yes" } else { "no" }
                );
            }
        }
        if !self.fallbacks.is_empty() {
            let _ = writeln!(out, "\n## Fallbacks to replay\n");
            for note in &self.fallbacks {
                let _ = writeln!(out, "- `{}`: {} ({}x)", note.message_type, note.reason, note.count);
            }
        }
        for warning in &self.warnings {
            let _ = writeln!(
                out,
                "\nWarning: `{}`.`{}`: {}",
                warning.message_type.as_deref().unwrap_or("?"),
                warning.field,
                warning.note
            );
        }
        for note in &self.notes {
            let _ = writeln!(out, "\nNote: {note}");
        }
    }
}

impl RequestKeyed {
    fn write_markdown(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "\n## Response for the right request (`request_keyed`)\n\nRecorded requests replayed in shuffled order \
             (seed {}): share of responses with the body and shape recorded for that same request.\n\n\
             | Type | Right response |\n|---|---|\n| (total) | {} |",
            self.seed,
            cell(self.total)
        );
        for entry in &self.by_type {
            let _ = writeln!(out, "| {} | {} |", entry.message_type, cell(entry.score));
        }
    }
}

fn counts(score: Score) -> String {
    if score.applicable == 0 {
        "-".to_string()
    } else {
        format!("{}/{}", score.passed, score.applicable)
    }
}

fn percent_text(percent: Option<f64>) -> String {
    percent.map_or_else(|| "n/a".to_string(), |value| format!("{value:.1}%"))
}

fn millis_text(value: Option<f64>) -> String {
    value.map_or_else(|| "-".to_string(), |value| format!("{value:.0}"))
}

fn cell(score: Score) -> String {
    match score.percent {
        Some(percent) => format!("{percent:.1}% ({}/{})", score.passed, score.applicable),
        None => "-".to_string(),
    }
}

/// Acumula os acertos por tipo e no total, na ordem em que os tipos aparecem no nome.
#[derive(Debug, Default)]
pub(crate) struct Tally {
    by_type: BTreeMap<String, Levels>,
    total: Levels,
    unpaired: usize,
    unclassified: usize,
}

/// O que a comparação de uma troca diz sobre N0 e N1.
pub(crate) struct ExchangeOutcome<'a> {
    pub(crate) message_type: &'a str,
    /// Algum tipo da especificação explica o pedido.
    pub(crate) classified: bool,
    /// Nem a gravação nem o candidato responderam.
    pub(crate) both_silent: bool,
    pub(crate) identical: bool,
    pub(crate) equivalent: bool,
}

impl Tally {
    /// Registra `count` mensagens do tipo no nível, `passed` delas certas.
    pub(crate) fn add(&mut self, message_type: &str, level: Level, count: usize, passed: usize) {
        let add = |score: &mut Score| {
            score.applicable += count;
            score.passed += passed;
        };
        add(self.by_type.entry(message_type.to_string()).or_default().slot(level));
        add(self.total.slot(level));
    }

    pub(crate) fn record(&mut self, message_type: &str, level: Level, passed: bool) {
        self.add(message_type, level, 1, usize::from(passed));
    }

    /// Registra N0 e N1 de uma troca. Pedido sem tipo falha nos dois (sem tipo não há comparação campo a campo, e a
    /// igualdade de bytes por replay não prova o que o nível promete); troca em que ninguém respondeu não tem o que
    /// comparar e sai do denominador, contada à parte.
    pub(crate) fn record_exchange(&mut self, outcome: &ExchangeOutcome) {
        let name = outcome.message_type;
        if outcome.both_silent {
            self.unpaired += 1;
            return;
        }
        if !outcome.classified {
            self.unclassified += 1;
            self.record(name, Level::N0, false);
            self.record(name, Level::N1, false);
            return;
        }
        self.record(name, Level::N0, outcome.identical);
        self.record(name, Level::N1, outcome.identical || outcome.equivalent);
    }

    /// Trocas fora do denominador por falta de resposta, e trocas sem tipo contadas como falha.
    pub(crate) fn exchange_counts(&self) -> (usize, usize) {
        (self.unpaired, self.unclassified)
    }

    pub(crate) fn finish(self) -> (Levels, Vec<TypeFidelity>) {
        let seal = |mut levels: Levels| {
            for level in Level::ALL {
                let score = levels.get(level);
                *levels.slot(level) = Score::of(score.applicable, score.passed);
            }
            levels
        };
        let by_type = self
            .by_type
            .into_iter()
            .map(|(message_type, levels)| TypeFidelity {
                message_type,
                levels: seal(levels),
            })
            .collect();
        (seal(self.total), by_type)
    }
}

/// A execução anterior, lida de um relatório `--json` (só o que a comparação usa).
#[derive(Debug, Clone, Deserialize)]
pub struct Baseline {
    total: Levels,
    #[serde(default)]
    by_type: Vec<TypeFidelity>,
    #[serde(default)]
    request_keyed: Option<RequestKeyed>,
}

impl Baseline {
    pub fn from_json(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Up,
    Down,
    /// O nível passou a se aplicar (antes não havia o que medir).
    Appeared,
    /// O nível deixou de se aplicar.
    Disappeared,
}

impl ChangeKind {
    fn sign(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "DOWN",
            Self::Appeared => "new",
            Self::Disappeared => "gone",
        }
    }
}

/// Mudança de um nível entre as duas execuções.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LevelChange {
    /// Ausente na mudança do total.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_type: Option<String>,
    pub level: Level,
    pub before: Option<f64>,
    pub after: Option<f64>,
    pub kind: ChangeKind,
}

/// O que subiu e o que caiu em relação à execução anterior.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Comparison {
    pub improvements: usize,
    pub regressions: usize,
    /// Mudanças do total e, depois, por tipo; níveis que ficaram iguais não aparecem.
    pub changes: Vec<LevelChange>,
    /// Mudanças de `request_keyed` (total e por tipo); contam em `improvements` e `regressions`. Uma execução anterior
    /// sem a métrica faz tudo aparecer como `new`, não como queda.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub request_keyed: Vec<KeyedChange>,
}

/// Mudança de `request_keyed` entre as duas execuções.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KeyedChange {
    /// Ausente na mudança do total.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_type: Option<String>,
    pub before: Option<f64>,
    pub after: Option<f64>,
    pub kind: ChangeKind,
}

impl Comparison {
    fn write_markdown(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "\n## Against the baseline\n\n{} level(s) up, {} down.\n",
            self.improvements, self.regressions
        );
        if self.changes.is_empty() && self.request_keyed.is_empty() {
            let _ = writeln!(out, "No change.");
            return;
        }
        let _ = writeln!(out, "| Type | Level | Before | After | Change |\n|---|---|---|---|---|");
        for change in &self.changes {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                change.message_type.as_deref().unwrap_or("(total)"),
                change.level.label(),
                percent_text(change.before),
                percent_text(change.after),
                change.kind.sign(),
            );
        }
        for change in &self.request_keyed {
            let _ = writeln!(
                out,
                "| {} | request_keyed | {} | {} | {} |",
                change.message_type.as_deref().unwrap_or("(total)"),
                percent_text(change.before),
                percent_text(change.after),
                change.kind.sign(),
            );
        }
    }
}

fn change_of(before: Option<f64>, after: Option<f64>) -> Option<ChangeKind> {
    match (before, after) {
        (None, None) => None,
        (None, Some(_)) => Some(ChangeKind::Appeared),
        (Some(_), None) => Some(ChangeKind::Disappeared),
        (Some(before), Some(after)) if after - before > SAME_EPSILON => Some(ChangeKind::Up),
        (Some(before), Some(after)) if before - after > SAME_EPSILON => Some(ChangeKind::Down),
        (Some(_), Some(_)) => None,
    }
}

fn compare(report: &FidelityReport, baseline: &Baseline) -> Comparison {
    let mut changes = Vec::new();
    let mut push = |message_type: Option<&str>, before: &Levels, after: &Levels| {
        for level in Level::ALL {
            let (before, after) = (before.get(level).percent, after.get(level).percent);
            if let Some(kind) = change_of(before, after) {
                changes.push(LevelChange {
                    message_type: message_type.map(str::to_string),
                    level,
                    before,
                    after,
                    kind,
                });
            }
        }
    };
    push(None, &baseline.total, &report.total);
    let empty = Levels::default();
    let before_of = |name: &str| {
        baseline
            .by_type
            .iter()
            .find(|entry| entry.message_type == name)
            .map_or(&empty, |entry| &entry.levels)
    };
    for entry in &report.by_type {
        push(Some(&entry.message_type), before_of(&entry.message_type), &entry.levels);
    }
    for gone in baseline.by_type.iter().filter(|old| {
        report
            .by_type
            .iter()
            .all(|entry| entry.message_type != old.message_type)
    }) {
        push(Some(&gone.message_type), &gone.levels, &empty);
    }
    let request_keyed = keyed_changes(report.request_keyed.as_ref(), baseline.request_keyed.as_ref());
    let kinds = || {
        changes
            .iter()
            .map(|change| change.kind)
            .chain(request_keyed.iter().map(|change| change.kind))
    };
    let improvements = kinds().filter(|kind| *kind == ChangeKind::Up).count();
    let regressions = kinds().filter(|kind| *kind == ChangeKind::Down).count();
    Comparison {
        improvements,
        regressions,
        changes,
        request_keyed,
    }
}

/// Mudanças de `request_keyed`: total e depois cada tipo, de quem tem a métrica agora ou tinha antes.
fn keyed_changes(now: Option<&RequestKeyed>, before: Option<&RequestKeyed>) -> Vec<KeyedChange> {
    let mut changes = Vec::new();
    let mut push = |message_type: Option<&str>, before: Option<f64>, after: Option<f64>| {
        if let Some(kind) = change_of(before, after) {
            changes.push(KeyedChange {
                message_type: message_type.map(str::to_string),
                before,
                after,
                kind,
            });
        }
    };
    push(
        None,
        before.and_then(|keyed| keyed.total.percent),
        now.and_then(|keyed| keyed.total.percent),
    );
    let percent_of = |keyed: Option<&RequestKeyed>, name: &str| {
        keyed
            .and_then(|keyed| keyed.by_type.iter().find(|entry| entry.message_type == name))
            .and_then(|entry| entry.score.percent)
    };
    let mut names: Vec<&str> = [now, before]
        .into_iter()
        .flatten()
        .flat_map(|keyed| keyed.by_type.iter().map(|entry| entry.message_type.as_str()))
        .collect();
    names.sort_unstable();
    names.dedup();
    for name in names {
        push(Some(name), percent_of(before, name), percent_of(now, name));
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(tally: Tally) -> FidelityReport {
        let (total, by_type) = tally.finish();
        FidelityReport {
            mode: Mode::Simulator,
            exchanges: 0,
            unpaired: 0,
            unclassified: 0,
            total,
            by_type,
            state_deviations: Vec::new(),
            fallbacks: Vec::new(),
            rhythm: Vec::new(),
            request_keyed: None,
            divergences: Vec::new(),
            warnings: Vec::new(),
            notes: Vec::new(),
            comparison: None,
        }
    }

    fn tally(passed: usize, of: usize) -> Tally {
        let mut tally = Tally::default();
        tally.add("read", Level::N1, of, passed);
        tally
    }

    #[test]
    fn a_level_without_messages_has_no_percent() {
        let report = report(tally(1, 2));
        assert_eq!(report.total.n1.percent, Some(50.0));
        assert_eq!(report.total.n3.percent, None);
        assert_eq!(report.lowest_percent(), Some(50.0));
    }

    #[test]
    fn comparison_lists_what_rose_and_what_fell() {
        let before = report(tally(1, 2));
        let baseline = Baseline::from_json(&before.to_json().unwrap()).unwrap();
        let better = report(tally(2, 2)).compared_to(&baseline);
        let comparison = better.comparison.unwrap();
        assert_eq!((comparison.improvements, comparison.regressions), (2, 0));
        let worse = report(tally(0, 2)).compared_to(&baseline);
        assert!(worse.regressed());
    }

    #[test]
    fn identical_runs_show_no_change() {
        let run = report(tally(1, 2));
        let baseline = Baseline::from_json(&run.to_json().unwrap()).unwrap();
        let comparison = run.compared_to(&baseline).comparison.unwrap();
        assert!(comparison.changes.is_empty());
    }

    #[test]
    fn a_type_missing_from_the_baseline_appears_as_new() {
        let baseline = Baseline::from_json(&report(Tally::default()).to_json().unwrap()).unwrap();
        let comparison = report(tally(1, 1)).compared_to(&baseline).comparison.unwrap();
        assert!(
            comparison
                .changes
                .iter()
                .any(|change| change.kind == ChangeKind::Appeared)
        );
        assert_eq!(comparison.regressions, 0);
    }

    #[test]
    fn markdown_has_the_level_table_and_the_type_table() {
        let text = report(tally(1, 2)).to_markdown();
        assert!(text.contains("| N1 |"), "{text}");
        assert!(text.contains("| read | - | 50.0% (1/2) |"), "{text}");
    }
}
