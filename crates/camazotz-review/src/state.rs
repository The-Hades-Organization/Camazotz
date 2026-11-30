//! Estado puro da revisão: nada de terminal. As teclas viram comandos, os comandos viram ajustes (`Override`) que
//! passam por `apply_override`, e cada ajuste guarda a especificação anterior para desfazer.

use std::collections::BTreeSet;

use camazotz_infer::apply_override;
use camazotz_spec::{
    CounterRule, FieldRule, MessageType, Override, OverrideAction, OverrideTarget, SemanticClass, SizeRule, SizeSpan,
    Spec, StringEncoding, TimestampFormat, TimestampRule,
};

use crate::matching::{Captured, classify};

/// Tecla já traduzida, sem depender do terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    Backspace,
    Up,
    Down,
    Left,
    Right,
}

/// O que o laço da interface faz depois de uma tecla.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Continue,
    Quit,
}

/// O que a próxima entrada de texto vai ser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prompt {
    Rename,
    Class,
    Split,
    Resize,
}

/// Modo de entrada: navegação ou digitação de um valor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Browse,
    Input { label: &'static str, buffer: String },
}

pub struct ReviewState {
    pub spec: Spec,
    pub messages: Vec<Captured>,
    /// Índice (em `spec.messages`) do tipo de cada mensagem, quando algum casa.
    pub matched: Vec<Option<usize>>,
    pub message: usize,
    pub field: usize,
    pub mode: Mode,
    pub status: String,
    pub editable: bool,
    pub changed: bool,
    prompt: Option<Prompt>,
    history: Vec<Spec>,
}

/// Lê a classe digitada: `unknown|constant|string|volatile|counter|size[:whole|after|next]|timestamp:<fmt>|enumeration`.
/// `samples` são os bytes do campo em cada mensagem do tipo (dão o valor de `constant` e os de `enumeration`).
pub fn parse_class(text: &str, samples: &[Vec<u8>]) -> Result<(SemanticClass, Option<FieldRule>), String> {
    let (name, arg) = match text.trim().split_once(':') {
        Some((name, arg)) => (name, Some(arg)),
        None => (text.trim(), None),
    };
    let plain = |class| {
        if arg.is_some() {
            Err(format!("`{name}` takes no argument"))
        } else {
            Ok((class, None))
        }
    };
    match name {
        "unknown" => plain(SemanticClass::Unknown),
        "volatile" => plain(SemanticClass::Volatile),
        "string" => plain(SemanticClass::String {
            encoding: StringEncoding::Utf8,
        }),
        "constant" => {
            let value = samples
                .first()
                .cloned()
                .ok_or("no message of this type to take the value from")?;
            plain(SemanticClass::Constant { value })
        }
        "enumeration" => {
            let values: BTreeSet<u64> = samples
                .iter()
                .filter(|bytes| !bytes.is_empty() && bytes.len() <= 8)
                .map(|bytes| bytes.iter().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte)))
                .collect();
            plain(SemanticClass::Enumeration {
                values: values.into_iter().collect(),
            })
        }
        "counter" => {
            let rule = CounterRule {
                step: None,
                wrap: None,
                shared_across_types: false,
            };
            if arg.is_some() {
                return Err("`counter` takes no argument".to_owned());
            }
            Ok((SemanticClass::Counter, Some(FieldRule::Counter(rule))))
        }
        "size" => {
            let span = match arg {
                None | Some("whole") => SizeSpan::WholeMessage,
                Some("after") => SizeSpan::AfterField,
                Some("next") => SizeSpan::NextField,
                Some(other) => return Err(format!("size span `{other}`: use whole, after or next")),
            };
            Ok((
                SemanticClass::Size,
                Some(FieldRule::Size(SizeRule {
                    span,
                    scale: 1,
                    delta: 0,
                })),
            ))
        }
        "timestamp" => {
            let format = match arg {
                Some("date_dmy") => TimestampFormat::DateDmy,
                Some("time_hms") => TimestampFormat::TimeHms,
                Some("iso8601") => TimestampFormat::Iso8601,
                _ => return Err("timestamp needs a format: date_dmy, time_hms or iso8601".to_owned()),
            };
            Ok((
                SemanticClass::Timestamp,
                Some(FieldRule::Timestamp(TimestampRule { format })),
            ))
        }
        other => Err(format!(
            "unknown class `{other}`: unknown, constant, string, volatile, counter, size[:whole|after|next], \
             timestamp:<date_dmy|time_hms|iso8601>, enumeration"
        )),
    }
}

impl ReviewState {
    pub fn new(spec: Spec, messages: Vec<Captured>, editable: bool) -> Self {
        let matched = messages
            .iter()
            .map(|message| classify(&spec.messages, message.direction, &message.bytes))
            .collect();
        Self {
            spec,
            messages,
            matched,
            message: 0,
            field: 0,
            mode: Mode::Browse,
            status: String::new(),
            editable,
            changed: false,
            prompt: None,
            history: Vec::new(),
        }
    }

    /// O tipo da mensagem sob o cursor.
    pub fn current_type(&self) -> Option<&MessageType> {
        self.matched
            .get(self.message)
            .copied()
            .flatten()
            .and_then(|index| self.spec.messages.get(index))
    }

    fn field_count(&self) -> usize {
        self.current_type().map_or(0, |ty| ty.fields.len())
    }

    /// Bytes do campo `field` do tipo atual em cada mensagem da captura que casa com ele.
    fn field_samples(&self) -> Vec<Vec<u8>> {
        let Some(ty) = self.current_type() else {
            return Vec::new();
        };
        let type_index = self.matched[self.message];
        self.messages
            .iter()
            .zip(&self.matched)
            .filter(|(_, matched)| **matched == type_index)
            .filter_map(|(message, _)| {
                let layout = ty.resolved(&message.bytes)?;
                let field = layout.fields.get(self.field)?;
                message
                    .bytes
                    .get(field.offset..field.offset + field.width)
                    .map(<[u8]>::to_vec)
            })
            .collect()
    }

    /// A chave estável do campo atual: índice de token em tipos de campos delimitados, senão o deslocamento.
    fn target(&self) -> Option<(String, OverrideTarget)> {
        let ty = self.current_type()?;
        let field = ty.fields.get(self.field)?;
        let target = if ty.has_variable_fields() {
            OverrideTarget::Token { index: self.field }
        } else {
            OverrideTarget::Offset { offset: field.offset }
        };
        Some((ty.id.clone(), target))
    }

    fn apply(&mut self, action: OverrideAction) {
        if !self.editable {
            self.status = "read-only view: use `camazotz review` to edit".to_owned();
            return;
        }
        let Some((message, target)) = self.target() else {
            self.status = "no field here".to_owned();
            return;
        };
        let entry = Override {
            message,
            target,
            action,
        };
        let before = self.spec.clone();
        match apply_override(&mut self.spec, &entry) {
            Ok(()) => {
                self.spec.overrides.push(entry);
                self.history.push(before);
                self.changed = true;
                self.field = self.field.min(self.field_count().saturating_sub(1));
                self.status = "applied".to_owned();
            }
            Err(err) => {
                self.spec = before;
                self.status = format!("not applied: {err}");
            }
        }
    }

    fn undo(&mut self) {
        match self.history.pop() {
            Some(previous) => {
                self.spec = previous;
                self.field = self.field.min(self.field_count().saturating_sub(1));
                self.status = "undone".to_owned();
            }
            None => self.status = "nothing to undo".to_owned(),
        }
    }

    fn begin(&mut self, prompt: Prompt, label: &'static str) {
        if !self.editable {
            self.status = "read-only view: use `camazotz review` to edit".to_owned();
        } else if self.current_type().is_none() {
            self.status = "no field here".to_owned();
        } else {
            self.prompt = Some(prompt);
            self.mode = Mode::Input {
                label,
                buffer: String::new(),
            };
        }
    }

    fn finish(&mut self, text: &str) {
        let Some(prompt) = self.prompt.take() else { return };
        let number = |text: &str| {
            text.trim()
                .parse::<usize>()
                .map_err(|_| format!("`{text}` is not a number"))
        };
        let action = match prompt {
            Prompt::Rename => Ok(OverrideAction::Rename {
                name: text.trim().to_owned(),
            }),
            Prompt::Class => parse_class(text, &self.field_samples())
                .map(|(semantics, rule)| OverrideAction::SetClass { semantics, rule }),
            Prompt::Split => number(text).map(|at| OverrideAction::Split { at }),
            Prompt::Resize => number(text).map(|width| OverrideAction::Resize { width }),
        };
        match action {
            Ok(action) => self.apply(action),
            Err(err) => self.status = err,
        }
    }

    pub fn handle_key(&mut self, key: Key) -> Outcome {
        if let Mode::Input { buffer, .. } = &mut self.mode {
            match key {
                Key::Char(c) => buffer.push(c),
                Key::Backspace => {
                    buffer.pop();
                }
                Key::Esc => {
                    self.mode = Mode::Browse;
                    self.prompt = None;
                }
                Key::Enter => {
                    let text = std::mem::take(buffer);
                    self.mode = Mode::Browse;
                    self.finish(&text);
                }
                _ => {}
            }
            return Outcome::Continue;
        }
        match key {
            Key::Char('q') | Key::Esc => return Outcome::Quit,
            Key::Down | Key::Char('j') => {
                self.message = (self.message + 1).min(self.messages.len().saturating_sub(1));
                self.field = 0;
            }
            Key::Up | Key::Char('k') => {
                self.message = self.message.saturating_sub(1);
                self.field = 0;
            }
            Key::Right | Key::Char('l') => self.field = (self.field + 1).min(self.field_count().saturating_sub(1)),
            Key::Left | Key::Char('h') => self.field = self.field.saturating_sub(1),
            Key::Char('r') => self.begin(Prompt::Rename, "rename to"),
            Key::Char('c') => self.begin(Prompt::Class, "class"),
            Key::Char('s') => self.begin(Prompt::Split, "split after bytes"),
            Key::Char('w') => self.begin(Prompt::Resize, "width in bytes"),
            Key::Char('m') => self.apply(OverrideAction::Merge),
            Key::Char('u') => self.undo(),
            _ => {}
        }
        Outcome::Continue
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    use camazotz_spec::{Confidence, DeviceRole, Direction, Endianness, Field, MessageRole, Protocol, Transport};

    use super::*;

    fn field(name: &str, offset: usize, width: usize) -> Field {
        Field {
            name: name.to_owned(),
            offset,
            width,
            endianness: Endianness::Big,
            semantics: SemanticClass::Unknown,
            confidence: Confidence::new(0.5).expect("valid"),
            evidence: Vec::new(),
            rule: None,
            delimiter: None,
            width_from: None,
        }
    }

    /// Um tipo de três campos (constante, dois bytes, um byte) e três mensagens sintéticas.
    pub(crate) fn sample_state(editable: bool) -> ReviewState {
        let mut head = field("head", 0, 1);
        head.semantics = SemanticClass::Constant { value: vec![0x10] };
        let ty = MessageType {
            id: "t".to_owned(),
            opcode: None,
            type_key: None,
            direction: Direction::ClientToDevice,
            role: MessageRole::Request,
            responds_to: None,
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            segmentation: None,
            initiative: None,
            fields: vec![head, field("a", 1, 2), field("b", 3, 1)],
        };
        let protocol = Protocol {
            name: "t".to_owned(),
            transport: Transport::Udp,
            device_role: DeviceRole::Server,
            port: None,
            decryption: None,
        };
        let mut spec = Spec::new(protocol);
        spec.messages.push(ty);
        let messages = [[0x10, 0, 1, 9], [0x10, 0, 2, 9], [0x10, 0, 3, 8]]
            .iter()
            .map(|bytes| Captured {
                direction: Direction::ClientToDevice,
                bytes: bytes.to_vec(),
            })
            .collect();
        ReviewState::new(spec, messages, editable)
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::sample_state as state;
    use super::*;

    fn type_in(state: &mut ReviewState, text: &str) {
        for c in text.chars() {
            state.handle_key(Key::Char(c));
        }
        state.handle_key(Key::Enter);
    }

    #[test]
    fn navigation_is_clamped_and_resets_the_field() {
        let mut s = state(true);
        s.handle_key(Key::Right);
        s.handle_key(Key::Right);
        s.handle_key(Key::Right);
        assert_eq!(s.field, 2);
        s.handle_key(Key::Down);
        assert_eq!((s.message, s.field), (1, 0));
        for _ in 0..5 {
            s.handle_key(Key::Down);
        }
        assert_eq!(s.message, 2);
    }

    #[test]
    fn renaming_records_an_override_and_undo_restores_the_spec() {
        let mut s = state(true);
        s.handle_key(Key::Right);
        s.handle_key(Key::Char('r'));
        type_in(&mut s, "length");
        assert_eq!(s.spec.messages[0].fields[1].name, "length");
        assert_eq!(s.spec.overrides.len(), 1);
        assert!(s.changed);
        s.handle_key(Key::Char('u'));
        assert_eq!(s.spec.messages[0].fields[1].name, "a");
        assert!(s.spec.overrides.is_empty());
    }

    #[test]
    fn merge_then_split_changes_the_layout() {
        let mut s = state(true);
        s.handle_key(Key::Right);
        s.handle_key(Key::Char('m'));
        assert_eq!(s.spec.messages[0].fields.len(), 2);
        assert_eq!(s.spec.messages[0].fields[1].width, 3);
        s.handle_key(Key::Char('s'));
        type_in(&mut s, "1");
        assert_eq!(s.spec.messages[0].fields.len(), 3);
        assert_eq!(s.spec.overrides.len(), 2);
    }

    #[test]
    fn a_rejected_edit_leaves_the_spec_alone_and_says_why() {
        let mut s = state(true);
        s.handle_key(Key::Char('s'));
        type_in(&mut s, "9");
        assert_eq!(s.spec.messages[0].fields.len(), 3);
        assert!(s.status.starts_with("not applied"), "{}", s.status);
        assert!(s.spec.overrides.is_empty());
    }

    #[test]
    fn a_read_only_view_refuses_edits() {
        let mut s = state(false);
        s.handle_key(Key::Char('r'));
        assert_eq!(s.mode, Mode::Browse);
        s.handle_key(Key::Char('m'));
        assert!(s.spec.overrides.is_empty());
        assert!(s.status.contains("read-only"));
    }

    #[test]
    fn escape_cancels_an_input_and_q_quits() {
        let mut s = state(true);
        s.handle_key(Key::Char('r'));
        s.handle_key(Key::Char('x'));
        s.handle_key(Key::Esc);
        assert_eq!(s.mode, Mode::Browse);
        assert_eq!(s.handle_key(Key::Char('q')), Outcome::Quit);
    }

    #[test]
    fn class_text_is_parsed_with_samples() {
        let samples = vec![vec![0, 3], vec![0, 1], vec![0, 3]];
        assert_eq!(
            parse_class("constant", &samples).map(|(class, _)| class),
            Ok(SemanticClass::Constant { value: vec![0, 3] })
        );
        assert_eq!(
            parse_class("enumeration", &samples).map(|(class, _)| class),
            Ok(SemanticClass::Enumeration { values: vec![1, 3] })
        );
        assert!(matches!(
            parse_class("size:after", &samples),
            Ok((
                SemanticClass::Size,
                Some(FieldRule::Size(SizeRule {
                    span: SizeSpan::AfterField,
                    ..
                }))
            ))
        ));
        assert!(parse_class("timestamp", &samples).is_err());
        assert!(parse_class("bogus", &samples).is_err());
    }

    #[test]
    fn setting_a_class_by_key_uses_the_samples_of_the_type() {
        let mut s = state(true);
        s.handle_key(Key::Right);
        s.handle_key(Key::Char('c'));
        type_in(&mut s, "enumeration");
        assert_eq!(
            s.spec.messages[0].fields[1].semantics,
            SemanticClass::Enumeration { values: vec![1, 2, 3] }
        );
    }
}
