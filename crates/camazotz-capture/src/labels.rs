//! Rótulos de ação de uma gravação do `relay`: quem pôs, em que intervalo e a que blocos de tráfego se aplicam.
//!
//! A regra (a mesma do formato, ver [`recording`](crate::recording)): o tráfego que vem depois de uma marca, até a
//! próxima marca ou o fim da ação, pertence à ação da marca. Vale a ordem do arquivo, não o relógio.

use std::io::Read;

use crate::relay::recording::{Entry, Mark, RecordingError, RecordingReader};

/// Acompanha a ação aberta enquanto se lê uma gravação na ordem do arquivo.
#[derive(Debug, Default, Clone)]
pub struct LabelTracker {
    current: Option<String>,
}

impl LabelTracker {
    /// Sem ação aberta.
    pub fn new() -> Self {
        Self::default()
    }

    /// Aplica uma marca: abre a ação nova (encerrando a anterior) ou só encerra.
    pub fn apply(&mut self, mark: &Mark) {
        self.current.clone_from(&mark.action);
    }

    /// Ação aberta agora, se houver.
    pub fn current(&self) -> Option<&str> {
        self.current.as_deref()
    }
}

/// Um intervalo rotulado de uma gravação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionSpan {
    /// Nome da ação.
    pub action: String,
    /// Instante da marca que abriu o intervalo (ns desde a época Unix, UTC).
    pub start_ns: u64,
    /// Instante da marca que o fechou; `None` se ficou aberto até o fim da gravação.
    pub end_ns: Option<u64>,
    /// Blocos de tráfego gravados dentro do intervalo.
    pub records: u64,
}

/// Os intervalos de ação de uma gravação, na ordem em que foram abertos. Gravação sem marcas devolve lista vazia.
pub fn action_spans<R: Read>(mut reader: RecordingReader<R>) -> Result<Vec<ActionSpan>, RecordingError> {
    let mut spans: Vec<ActionSpan> = Vec::new();
    let mut open = false;
    while let Some(entry) = reader.next_entry()? {
        match entry {
            Entry::Data(_) => {
                if open && let Some(span) = spans.last_mut() {
                    span.records += 1;
                }
            }
            Entry::Mark(mark) => {
                if open && let Some(span) = spans.last_mut() {
                    span.end_ns = Some(mark.timestamp_ns);
                }
                open = mark.action.is_some();
                if let Some(action) = mark.action {
                    spans.push(ActionSpan {
                        action,
                        start_ns: mark.timestamp_ns,
                        end_ns: None,
                        records: 0,
                    });
                }
            }
        }
    }
    Ok(spans)
}

/// Os nomes das ações de uma lista de intervalos, sem repetir, na ordem da primeira aparição.
pub fn action_names(spans: &[ActionSpan]) -> Vec<&str> {
    let mut names: Vec<&str> = Vec::new();
    for span in spans {
        if !names.contains(&span.action.as_str()) {
            names.push(&span.action);
        }
    }
    names
}
