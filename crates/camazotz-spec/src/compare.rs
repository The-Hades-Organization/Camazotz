//! Comparação de duas versões de um protocolo, a partir de duas especificações: o que mudou entre elas.
//!
//! Os ids de tipos e de estados saem da inferência e não são estáveis entre duas execuções, então tudo casa por
//! conteúdo: tipos pela direção, o papel e a identidade (opcode ou chave textual, com o elemento do corpo quando há;
//! sem nenhum dos dois, a semelhança de layout); campos pelo deslocamento e, na sobra, pela classe e o deslocamento
//! mais próximo; transições pelos tipos de mensagem que as cercam. A função [`compare`] não faz entrada nem saída.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;

use serde::{Serialize, Serializer};
use serde_json::{Value, json};

use crate::body::{JsonClass, JsonField, MessageBody};
use crate::field::{Field, FieldRule, SemanticClass};
use crate::framing::StreamFraming;
use crate::message::{Direction, MessageRole, MessageType, Opcode};
use crate::protocol::Transport;
use crate::sensitive::SensitiveKind;
use crate::spec::Spec;
use crate::states::StateMachine;
use crate::structure::{LengthForm, NodeClass, Structure, StructureNode, StructureShape, TagForm, normalized_path};

/// Semelhança mínima (índice de Jaccard dos trios deslocamento, largura e classe) para dois tipos sem opcode nem
/// chave textual serem o mesmo tipo.
pub const LAYOUT_SIMILARITY_MIN: f64 = 0.5;
/// Confiança abaixo da qual uma mudança que toca o campo é só um indício, e não conta como quebra.
pub const UNCERTAIN_CONFIDENCE_BELOW: f64 = 0.5;
/// Mensagens que sustentam um campo enumerado abaixo das quais uma mudança nos valores é só um indício.
pub const UNCERTAIN_EVIDENCE_BELOW: usize = 3;

/// Por que duas especificações não se comparam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompareError {
    /// Transportes diferentes: as mensagens não são as mesmas.
    TransportMismatch { old: Transport, new: Transport },
}

impl fmt::Display for CompareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TransportMismatch { old, new } => {
                write!(
                    f,
                    "cannot compare a {} and a {} specification",
                    transport_name(*old),
                    transport_name(*new)
                )
            }
        }
    }
}

impl std::error::Error for CompareError {}

fn transport_name(transport: Transport) -> &'static str {
    match transport {
        Transport::Tcp => "tcp",
        Transport::Udp => "udp",
    }
}

/// Tipo de mudança relatada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    TypeAdded,
    TypeRemoved,
    RespondsToChanged,
    FieldAdded,
    FieldRemoved,
    FieldMoved,
    FieldWidthChanged,
    FieldEndiannessChanged,
    FieldClassChanged,
    FieldRuleChanged,
    ConstantChanged,
    EnumValuesAdded,
    EnumValuesRemoved,
    TransitionAdded,
    TransitionRemoved,
    FieldWidthSourceChanged,
    SensitivePathChanged,
    FramingChanged,
    SensitiveMarkRemoved,
    SensitiveMarkAdded,
    SensitiveKindChanged,
    FieldDelimiterChanged,
}

impl ChangeKind {
    /// O nome como aparece no JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TypeAdded => "type_added",
            Self::TypeRemoved => "type_removed",
            Self::RespondsToChanged => "responds_to_changed",
            Self::FieldAdded => "field_added",
            Self::FieldRemoved => "field_removed",
            Self::FieldMoved => "field_moved",
            Self::FieldWidthChanged => "field_width_changed",
            Self::FieldEndiannessChanged => "field_endianness_changed",
            Self::FieldClassChanged => "field_class_changed",
            Self::FieldRuleChanged => "field_rule_changed",
            Self::ConstantChanged => "constant_changed",
            Self::EnumValuesAdded => "enum_values_added",
            Self::EnumValuesRemoved => "enum_values_removed",
            Self::TransitionAdded => "transition_added",
            Self::TransitionRemoved => "transition_removed",
            Self::FieldWidthSourceChanged => "field_width_source_changed",
            Self::SensitivePathChanged => "sensitive_path_changed",
            Self::FramingChanged => "framing_changed",
            Self::SensitiveMarkRemoved => "sensitive_mark_removed",
            Self::SensitiveMarkAdded => "sensitive_mark_added",
            Self::SensitiveKindChanged => "sensitive_kind_changed",
            Self::FieldDelimiterChanged => "field_delimiter_changed",
        }
    }
}

/// A identidade de um tipo entre versões: sentido, papel e a chave (`op=0x03`, `key=/a`, `key=/a+body=Get`,
/// `layout=<id>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TypeRef {
    pub direction: Direction,
    pub role: MessageRole,
    pub key: String,
}

impl TypeRef {
    /// Chave de ordenação: o sentido e o papel entram pela posição no enum, sem exigir `Ord` nos tipos da mensagem.
    fn sort_key(&self) -> (u8, u8, &str) {
        let direction = match self.direction {
            Direction::ClientToDevice => 0,
            Direction::DeviceToClient => 1,
        };
        let role = match self.role {
            MessageRole::Request => 0,
            MessageRole::Response => 1,
        };
        (direction, role, self.key.as_str())
    }
}

impl Ord for TypeRef {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for TypeRef {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for TypeRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let direction = match self.direction {
            Direction::ClientToDevice => "client_to_device",
            Direction::DeviceToClient => "device_to_client",
        };
        let role = match self.role {
            MessageRole::Request => "request",
            MessageRole::Response => "response",
        };
        write!(f, "{direction} {role} {}", self.key)
    }
}

impl Serialize for TypeRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Uma mudança entre as duas versões.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Change {
    #[serde(rename = "change")]
    pub kind: ChangeKind,
    /// O tipo a que a mudança pertence; ausente nas mudanças de transição e de enquadramento.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub type_ref: Option<TypeRef>,
    /// O que vale na versão antiga e importa para a mudança (nulo quando a coisa só existe na nova).
    pub old: Value,
    /// O que vale na versão nova (nulo quando a coisa só existe na antiga).
    pub new: Value,
    pub breaking: bool,
    pub uncertain: bool,
    /// Onde, dentro do tipo: `field at 4`, `node /30/06`. Vazio nas mudanças de tipo; nas sem tipo, a aresta ou o
    /// sentido.
    #[serde(skip)]
    pub place: String,
    /// O que mudou, em uma frase curta: `width 2 -> 4`.
    #[serde(skip)]
    pub what: String,
    /// Posição para ordenar as mudanças dentro do tipo.
    #[serde(skip)]
    order: (usize, String),
}

/// Contagens do resultado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Summary {
    pub types_added: usize,
    pub types_removed: usize,
    pub types_changed: usize,
    pub transitions_added: usize,
    pub transitions_removed: usize,
    pub breaking: usize,
    pub uncertain: usize,
}

/// O resultado da comparação: as mudanças, na ordem em que o texto as mostra, e as contagens.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Comparison {
    pub summary: Summary,
    pub changes: Vec<Change>,
}

impl Comparison {
    /// Há alguma mudança, de qualquer tipo.
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// A comparação espelhada tem as mesmas mudanças com `added` e `removed` trocados; esta função existe para o
    /// teste dessa simetria nomear o que troca.
    #[cfg(test)]
    pub fn mirrored_kind(kind: ChangeKind) -> ChangeKind {
        match kind {
            ChangeKind::TypeAdded => ChangeKind::TypeRemoved,
            ChangeKind::TypeRemoved => ChangeKind::TypeAdded,
            ChangeKind::FieldAdded => ChangeKind::FieldRemoved,
            ChangeKind::FieldRemoved => ChangeKind::FieldAdded,
            ChangeKind::EnumValuesAdded => ChangeKind::EnumValuesRemoved,
            ChangeKind::EnumValuesRemoved => ChangeKind::EnumValuesAdded,
            ChangeKind::TransitionAdded => ChangeKind::TransitionRemoved,
            ChangeKind::TransitionRemoved => ChangeKind::TransitionAdded,
            other => other,
        }
    }
}

/// Compara duas especificações; `old` é a versão de antes e `new` a de depois.
pub fn compare(old: &Spec, new: &Spec) -> Result<Comparison, CompareError> {
    if old.protocol.transport != new.protocol.transport {
        return Err(CompareError::TransportMismatch {
            old: old.protocol.transport,
            new: new.protocol.transport,
        });
    }
    let matching = Matching::build(old, new);
    let mut changes = Vec::new();
    for index in &matching.removed {
        let ty = &old.messages[*index];
        let type_ref = matching.old_refs[*index].clone();
        let breaking = ty.role == MessageRole::Request;
        changes.push(type_change(ChangeKind::TypeRemoved, type_ref, breaking));
    }
    for index in &matching.added {
        changes.push(type_change(
            ChangeKind::TypeAdded,
            matching.new_refs[*index].clone(),
            false,
        ));
    }
    for (old_index, new_index) in &matching.pairs {
        let context = TypeContext {
            type_ref: &matching.old_refs[*old_index],
            old_spec: old,
            new_spec: new,
            old_type: &old.messages[*old_index],
            new_type: &new.messages[*new_index],
        };
        context.diff(&matching, &mut changes);
    }
    changes.extend(framing_changes(old, new));
    changes.extend(transition_changes(old, new, &matching));
    Ok(finish(changes))
}

/// Ordena as mudanças como o texto as mostra e conta.
fn finish(mut changes: Vec<Change>) -> Comparison {
    // Uma mudança incerta é relatada e marcada, mas não conta como quebra (um único ponto para todas as espécies).
    for change in &mut changes {
        change.breaking &= !change.uncertain;
    }
    let blocks_with_breaking: HashSet<Option<TypeRef>> = changes
        .iter()
        .filter(|change| change.breaking)
        .map(|change| change.type_ref.clone())
        .collect();
    // Os tipos, depois o enquadramento, depois as transições; entre os tipos, os blocos com quebra primeiro; dentro do
    // bloco, a quebra primeiro.
    let section = |change: &Change| match (&change.type_ref, change.kind) {
        (Some(_), _) => 0,
        (None, ChangeKind::FramingChanged) => 1,
        (None, _) => 2,
    };
    changes.sort_by(|a, b| {
        let key = |change: &Change| {
            (
                section(change),
                !blocks_with_breaking.contains(&change.type_ref),
                change.type_ref.clone(),
                !change.breaking,
                change.order.clone(),
            )
        };
        key(a).cmp(&key(b))
    });
    let mut summary = Summary::default();
    let mut changed_types = HashSet::new();
    for change in &changes {
        match change.kind {
            ChangeKind::TypeAdded => summary.types_added += 1,
            ChangeKind::TypeRemoved => summary.types_removed += 1,
            ChangeKind::TransitionAdded => summary.transitions_added += 1,
            ChangeKind::TransitionRemoved => summary.transitions_removed += 1,
            // Do protocolo, não de um tipo: não entra em `types_changed`.
            ChangeKind::FramingChanged => {}
            _ => {
                changed_types.insert(change.type_ref.clone());
            }
        }
        summary.breaking += usize::from(change.breaking);
        summary.uncertain += usize::from(change.uncertain);
    }
    summary.types_changed = changed_types.len();
    Comparison { summary, changes }
}

fn type_change(kind: ChangeKind, type_ref: TypeRef, breaking: bool) -> Change {
    let description = json!({ "type": type_ref.to_string(), "direction": type_ref.direction, "role": type_ref.role });
    let (old, new) = if kind == ChangeKind::TypeRemoved {
        (description, Value::Null)
    } else {
        (Value::Null, description)
    };
    Change {
        kind,
        type_ref: Some(type_ref),
        old,
        new,
        breaking,
        uncertain: false,
        place: String::new(),
        what: String::new(),
        order: (0, String::new()),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Casamento de tipos

/// Quais tipos das duas versões são o mesmo tipo.
struct Matching {
    pairs: Vec<(usize, usize)>,
    removed: Vec<usize>,
    added: Vec<usize>,
    /// A chave de cada tipo da versão antiga e da nova, na grafia da antiga quando o tipo casou.
    old_refs: Vec<TypeRef>,
    new_refs: Vec<TypeRef>,
    /// `id` do tipo para a posição, em cada versão.
    old_by_id: HashMap<String, usize>,
    new_by_id: HashMap<String, usize>,
}

impl Matching {
    fn build(old: &Spec, new: &Spec) -> Self {
        let old_refs: Vec<TypeRef> = old.messages.iter().map(|ty| own_ref(ty, old, Side::Old)).collect();
        let mut new_refs: Vec<TypeRef> = new.messages.iter().map(|ty| own_ref(ty, new, Side::New)).collect();
        let mut candidates: Vec<(bool, f64, usize, usize)> = Vec::new();
        for (old_index, old_type) in old.messages.iter().enumerate() {
            for (new_index, new_type) in new.messages.iter().enumerate() {
                if old_type.direction != new_type.direction || old_type.role != new_type.role {
                    continue;
                }
                let similarity = layout_similarity(&old_type.fields, &new_type.fields);
                let identified = has_identity(old_type, old) || has_identity(new_type, new);
                let exact = old_refs[old_index] == new_refs[new_index];
                let eligible = if identified {
                    exact || same_but_one_body_element((old_type, old), (new_type, new))
                } else {
                    similarity >= LAYOUT_SIMILARITY_MIN
                };
                if eligible {
                    candidates.push((identified && !exact, similarity, old_index, new_index));
                }
            }
        }
        // Identidade igual primeiro, depois os mais parecidos; a ordem das listas desempata.
        candidates.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then(b.1.total_cmp(&a.1))
                .then(a.2.cmp(&b.2))
                .then(a.3.cmp(&b.3))
        });
        let mut old_taken = vec![false; old.messages.len()];
        let mut new_taken = vec![false; new.messages.len()];
        let mut pairs = Vec::new();
        for (_, _, old_index, new_index) in candidates {
            if old_taken[old_index] || new_taken[new_index] {
                continue;
            }
            old_taken[old_index] = true;
            new_taken[new_index] = true;
            pairs.push((old_index, new_index));
        }
        pairs.sort_unstable();
        for (old_index, new_index) in &pairs {
            new_refs[*new_index] = old_refs[*old_index].clone();
        }
        let removed = (0..old.messages.len()).filter(|index| !old_taken[*index]).collect();
        let added = (0..new.messages.len()).filter(|index| !new_taken[*index]).collect();
        Self {
            pairs,
            removed,
            added,
            old_refs,
            new_refs,
            old_by_id: index_by_id(&old.messages),
            new_by_id: index_by_id(&new.messages),
        }
    }

    /// A chave, na grafia da versão antiga, do tipo `id` da versão antiga ou da nova.
    fn ref_of(&self, side: Side, id: &str) -> Option<&TypeRef> {
        match side {
            Side::Old => self.old_by_id.get(id).map(|index| &self.old_refs[*index]),
            Side::New => self.new_by_id.get(id).map(|index| &self.new_refs[*index]),
        }
    }
}

#[derive(Clone, Copy)]
enum Side {
    Old,
    New,
}

fn index_by_id(messages: &[MessageType]) -> HashMap<String, usize> {
    messages
        .iter()
        .enumerate()
        .map(|(index, ty)| (ty.id.clone(), index))
        .collect()
}

fn has_identity(ty: &MessageType, spec: &Spec) -> bool {
    ty.opcode.is_some() || ty.type_key.is_some() || tlv_key_text(ty, spec).is_some()
}

/// A chave de segundo nível do tipo (`tlv=/30/a0` ou `tlv=/30/a0=0102`): ela entra na identidade, então trocá-la faz o
/// tipo deixar de casar com o da outra versão.
fn tlv_key_text(ty: &MessageType, spec: &Spec) -> Option<String> {
    let key = spec.tlv_keys.iter().find(|key| key.message == ty.id)?;
    Some(match &key.value {
        Some(value) => format!("tlv={}={value}", key.path),
        None => format!("tlv={}", key.path),
    })
}

/// O elemento do corpo que separa o tipo dos outros de mesma chave textual.
fn body_element<'a>(ty: &MessageType, spec: &'a Spec) -> Option<&'a str> {
    let key = spec.body_keys.iter().find(|key| key.message == ty.id)?;
    Some(&key.element)
}

/// A especificação só grava o elemento do corpo quando há outro tipo de mesma chave a separar; um lado sem ele não diz
/// qual era a operação, e então o resto da identidade basta para o par.
fn same_but_one_body_element(old: (&MessageType, &Spec), new: (&MessageType, &Spec)) -> bool {
    body_element(old.0, old.1).is_some() != body_element(new.0, new.1).is_some()
        && ref_without_body(old.0, old.1, Side::Old) == ref_without_body(new.0, new.1, Side::New)
}

/// A chave própria de um tipo, antes de casar.
fn own_ref(ty: &MessageType, spec: &Spec, side: Side) -> TypeRef {
    let mut type_ref = ref_without_body(ty, spec, side);
    if let Some(element) = body_element(ty, spec) {
        type_ref.key = format!("{}+body={element}", type_ref.key);
    }
    type_ref
}

fn ref_without_body(ty: &MessageType, spec: &Spec, side: Side) -> TypeRef {
    let tlv = tlv_key_text(ty, spec);
    let key = match (&ty.opcode, &ty.type_key) {
        (Some(opcode), _) => opcode_key(opcode),
        (None, Some(type_key)) => format!("key={}", type_key.value),
        (None, None) if tlv.is_some() => String::new(),
        // Um tipo só da versão nova tem chave própria: o id vem da inferência e pode coincidir com o de outro tipo antigo.
        (None, None) => match side {
            Side::Old => format!("layout={}", ty.id),
            Side::New => format!("layout=new:{}", ty.id),
        },
    };
    let key = match tlv {
        Some(tlv) if key.is_empty() => tlv,
        Some(tlv) => format!("{key}+{tlv}"),
        None => key,
    };
    TypeRef {
        direction: ty.direction,
        role: ty.role,
        key,
    }
}

fn opcode_key(opcode: &Opcode) -> String {
    let digits = opcode.width.max(1) * 2;
    match opcode.mask {
        Some(mask) => format!("op=0x{:0digits$x}/0x{mask:0digits$x}", opcode.value),
        None => format!("op=0x{:0digits$x}", opcode.value),
    }
}

/// Índice de Jaccard dos trios (deslocamento, largura, classe) dos campos de dois tipos.
fn layout_similarity(old: &[Field], new: &[Field]) -> f64 {
    let triples = |fields: &[Field]| -> BTreeSet<(usize, usize, &'static str)> {
        fields
            .iter()
            .map(|field| (field.offset, field.width, class_name(&field.semantics)))
            .collect()
    };
    let (a, b) = (triples(old), triples(new));
    let union = a.union(&b).count();
    if union == 0 {
        return 1.0;
    }
    a.intersection(&b).count() as f64 / union as f64
}

fn class_name(class: &SemanticClass) -> &'static str {
    match class {
        SemanticClass::Constant { .. } => "constant",
        SemanticClass::Variants { .. } => "variants",
        SemanticClass::Size => "size",
        SemanticClass::Counter => "counter",
        SemanticClass::Enumeration { .. } => "enumeration",
        SemanticClass::String { .. } => "string",
        SemanticClass::Echo => "echo",
        SemanticClass::Timestamp => "timestamp",
        SemanticClass::Volatile => "volatile",
        SemanticClass::Checksum => "checksum",
        SemanticClass::SessionId => "session_id",
        SemanticClass::Unknown => "unknown",
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Mudanças dentro de um tipo casado

struct TypeContext<'a> {
    type_ref: &'a TypeRef,
    old_spec: &'a Spec,
    new_spec: &'a Spec,
    old_type: &'a MessageType,
    new_type: &'a MessageType,
}

impl TypeContext<'_> {
    fn diff(&self, matching: &Matching, changes: &mut Vec<Change>) {
        self.responds_to(matching, changes);
        let scope = Scope::default();
        let pairs = diff_fields(&self.old_type.fields, &self.new_type.fields, &scope, |change| {
            changes.push(change.in_type(self.type_ref));
        });
        for (old_index, new_index) in pairs {
            self.sensitive(old_index, new_index, changes);
            self.nested(old_index, new_index, changes);
        }
    }

    fn responds_to(&self, matching: &Matching, changes: &mut Vec<Change>) {
        let keys = |side: Side, ty: &MessageType| -> BTreeSet<TypeRef> {
            ty.request_ids()
                .filter_map(|id| matching.ref_of(side, id).cloned())
                .collect()
        };
        let (old_keys, new_keys) = (keys(Side::Old, self.old_type), keys(Side::New, self.new_type));
        if self.old_type.role != MessageRole::Response || old_keys == new_keys {
            return;
        }
        let list = |keys: &BTreeSet<TypeRef>| -> Value { keys.iter().map(ToString::to_string).collect() };
        changes.push(Change {
            kind: ChangeKind::RespondsToChanged,
            type_ref: Some(self.type_ref.clone()),
            old: json!({ "responds_to": list(&old_keys) }),
            new: json!({ "responds_to": list(&new_keys) }),
            breaking: true,
            uncertain: false,
            place: String::new(),
            what: format!("answers {} -> {}", join_keys(&old_keys), join_keys(&new_keys)),
            order: (0, String::new()),
        });
    }

    /// As marcas de um campo que casou: sumiram, apareceram, passaram a apontar para outro lugar ou mudaram de
    /// natureza. Só a que aparece não quebra quem mascara pela versão antiga.
    fn sensitive(&self, old_index: usize, new_index: usize, changes: &mut Vec<Change>) {
        let old_field = &self.old_type.fields[old_index];
        let new_field = &self.new_type.fields[new_index];
        let old_marks = field_marks(self.old_spec, &self.old_type.id, &old_field.name);
        let new_marks = field_marks(self.new_spec, &self.new_type.id, &new_field.name);
        let old_paths: BTreeSet<&Option<String>> = old_marks.keys().collect();
        let new_paths: BTreeSet<&Option<String>> = new_marks.keys().collect();
        let uncertain = is_low_confidence(old_field) || is_low_confidence(new_field);
        let mut push = |kind: ChangeKind, breaking: bool, what: String, old: Value, new: Value| {
            changes.push(Change {
                kind,
                type_ref: Some(self.type_ref.clone()),
                old,
                new,
                breaking,
                uncertain,
                place: format!("field at {}", old_field.offset),
                what,
                order: (old_field.offset, kind.as_str().to_string()),
            });
        };
        let old_json = json!({ "offset": old_field.offset, "paths": old_paths });
        let new_json = json!({ "offset": new_field.offset, "paths": new_paths });
        match (old_paths.is_empty(), new_paths.is_empty()) {
            (true, true) => {}
            (false, true) => push(
                ChangeKind::SensitiveMarkRemoved,
                true,
                format!("sensitive mark removed ({})", path_list(&old_paths)),
                old_json,
                Value::Null,
            ),
            (true, false) => push(
                ChangeKind::SensitiveMarkAdded,
                false,
                format!("sensitive mark added ({})", path_list(&new_paths)),
                Value::Null,
                new_json,
            ),
            (false, false) => {
                if old_paths != new_paths {
                    let what = format!("sensitive path {} -> {}", path_list(&old_paths), path_list(&new_paths));
                    push(ChangeKind::SensitivePathChanged, true, what, old_json, new_json);
                }
                for (path, old_kinds, new_kinds) in kind_changes(&old_marks, &new_marks) {
                    let at = path.as_ref().map_or_else(String::new, |path| format!(" at {path}"));
                    let what = format!(
                        "sensitive kind {} -> {}{at}",
                        kind_list(&old_kinds),
                        kind_list(&new_kinds)
                    );
                    push(
                        ChangeKind::SensitiveKindChanged,
                        true,
                        what,
                        json!({ "offset": old_field.offset, "path": path, "kinds": old_kinds }),
                        json!({ "offset": new_field.offset, "path": path, "kinds": new_kinds }),
                    );
                }
            }
        }
    }

    /// Uma estrutura ou um corpo que só existe de um lado de um campo que casou: regra do campo mudou.
    fn presence_change(&self, old_field: &Field, new_field: &Field, what: &str, in_old: bool, in_new: bool) -> Change {
        let shown = |present: bool, offset: usize| -> Value {
            if present {
                json!({ "offset": offset, what: true })
            } else {
                Value::Null
            }
        };
        Change {
            kind: ChangeKind::FieldRuleChanged,
            type_ref: Some(self.type_ref.clone()),
            old: shown(in_old, old_field.offset),
            new: shown(in_new, new_field.offset),
            breaking: true,
            uncertain: false,
            place: format!("field at {}", old_field.offset),
            what: format!(
                "{what} {} -> {}",
                if in_old { "present" } else { "absent" },
                if in_new { "present" } else { "absent" }
            ),
            order: (old_field.offset, String::new()),
        }
    }

    /// Estruturas aninhadas e corpo JSON dos campos que casaram (`old_index` e `new_index` são posições de campo).
    fn nested(&self, old_index: usize, new_index: usize, changes: &mut Vec<Change>) {
        let old_field = &self.old_type.fields[old_index];
        let new_field = &self.new_type.fields[new_index];
        let old_structure = find_structure(&self.old_spec.structures, &self.old_type.id, old_index);
        let new_structure = find_structure(&self.new_spec.structures, &self.new_type.id, new_index);
        match (old_structure, new_structure) {
            (Some(old_structure), Some(new_structure)) => {
                diff_structure(old_structure, new_structure, old_field, new_field, &mut |change| {
                    changes.push(change.in_type(self.type_ref));
                });
            }
            (None, None) => {}
            (old_side, new_side) => changes.push(self.presence_change(
                old_field,
                new_field,
                "structure",
                old_side.is_some(),
                new_side.is_some(),
            )),
        }
        let old_body = find_body(&self.old_spec.bodies, &self.old_type.id, old_index);
        let new_body = find_body(&self.new_spec.bodies, &self.new_type.id, new_index);
        match (old_body, new_body) {
            (Some(old_body), Some(new_body)) => {
                diff_body(old_body, new_body, old_field, new_field, &mut |change| {
                    changes.push(change.in_type(self.type_ref));
                });
            }
            (None, None) => {}
            (old_side, new_side) => {
                changes.push(self.presence_change(old_field, new_field, "body", old_side.is_some(), new_side.is_some()))
            }
        }
    }
}

/// As marcas de um campo: a natureza por caminho marcado; o caminho `None` é a marca do campo todo.
type Marks = BTreeMap<Option<String>, BTreeSet<SensitiveKind>>;

fn field_marks(spec: &Spec, id: &str, field: &str) -> Marks {
    let mut marks = Marks::new();
    for mark in spec
        .sensitive
        .iter()
        .filter(|mark| mark.message == id && mark.field == field)
    {
        let path = mark.path.as_deref().map(normalized_path);
        marks.entry(path).or_default().insert(mark.kind);
    }
    marks
}

type KindChange = (Option<String>, BTreeSet<SensitiveKind>, BTreeSet<SensitiveKind>);

/// Trocas de natureza nos caminhos que as duas versões marcam. Sem nenhum caminho em comum (a marca mudou de lugar),
/// compara as naturezas do campo todo, com caminho `None`.
fn kind_changes(old: &Marks, new: &Marks) -> Vec<KindChange> {
    let shared: Vec<KindChange> = old
        .iter()
        .filter_map(|(path, kinds)| new.get(path).map(|other| (path.clone(), kinds.clone(), other.clone())))
        .collect();
    let compared = if shared.is_empty() {
        let all = |marks: &Marks| marks.values().flatten().copied().collect();
        vec![(None, all(old), all(new))]
    } else {
        shared
    };
    compared.into_iter().filter(|(_, a, b)| a != b).collect()
}

fn path_list(paths: &BTreeSet<&Option<String>>) -> String {
    let names: Vec<&str> = paths
        .iter()
        .map(|path| path.as_deref().unwrap_or("whole field"))
        .collect();
    names.join(", ")
}

fn kind_list(kinds: &BTreeSet<SensitiveKind>) -> String {
    let names: Vec<&str> = kinds.iter().map(|kind| kind.as_str()).collect();
    names.join(", ")
}

fn join_keys(keys: &BTreeSet<TypeRef>) -> String {
    if keys.is_empty() {
        return "nothing".to_string();
    }
    keys.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

fn find_structure<'a>(structures: &'a [Structure], id: &str, field: usize) -> Option<&'a Structure> {
    structures
        .iter()
        .find(|entry| entry.message == id && entry.field == field)
}

fn find_body<'a>(bodies: &'a [MessageBody], id: &str, field: usize) -> Option<&'a MessageBody> {
    bodies.iter().find(|entry| entry.message == id && entry.field == field)
}

impl Change {
    fn in_type(mut self, type_ref: &TypeRef) -> Self {
        self.type_ref = Some(type_ref.clone());
        self
    }
}

/// Onde os campos que se comparam estão: o tipo todo, ou dentro de uma estrutura de registros.
#[derive(Default)]
struct Scope {
    label: Option<String>,
}

impl Scope {
    fn place(&self, offset: usize) -> String {
        match &self.label {
            Some(label) => format!("{label} field at {offset}"),
            None => format!("field at {offset}"),
        }
    }

    fn locate(&self, mut value: Value) -> Value {
        if let (Some(label), Some(map)) = (&self.label, value.as_object_mut()) {
            map.insert("in".to_string(), Value::String(label.clone()));
        }
        value
    }
}

/// Casa e compara os campos de duas listas; devolve as posições dos pares casados.
fn diff_fields(old: &[Field], new: &[Field], scope: &Scope, mut emit: impl FnMut(Change)) -> Vec<(usize, usize)> {
    let mut pairs = Vec::new();
    let mut new_taken = vec![false; new.len()];
    let mut old_left = Vec::new();
    for (old_index, field) in old.iter().enumerate() {
        match new
            .iter()
            .enumerate()
            .find(|(new_index, other)| !new_taken[*new_index] && other.offset == field.offset)
        {
            Some((new_index, _)) => {
                new_taken[new_index] = true;
                pairs.push((old_index, new_index));
            }
            None => old_left.push(old_index),
        }
    }
    let mut removed = Vec::new();
    for old_index in old_left {
        let field = &old[old_index];
        let nearest = new
            .iter()
            .enumerate()
            .filter(|(new_index, other)| {
                !new_taken[*new_index] && class_name(&other.semantics) == class_name(&field.semantics)
            })
            .min_by_key(|(_, other)| (other.offset.abs_diff(field.offset), other.offset))
            .map(|(new_index, _)| new_index);
        match nearest {
            Some(new_index) => {
                new_taken[new_index] = true;
                pairs.push((old_index, new_index));
            }
            None => removed.push(old_index),
        }
    }
    pairs.sort_unstable();
    for old_index in removed {
        emit(field_presence(ChangeKind::FieldRemoved, &old[old_index], scope));
    }
    for (new_index, field) in new.iter().enumerate() {
        if !new_taken[new_index] {
            emit(field_presence(ChangeKind::FieldAdded, field, scope));
        }
    }
    for (old_index, new_index) in &pairs {
        let source = width_source_change(old, new, (*old_index, *new_index), &pairs);
        diff_field_pair(&old[*old_index], &new[*new_index], source, scope, &mut emit);
    }
    pairs
}

/// Deslocamentos, antes e depois, dos campos que dão a largura (`None`: largura que não vem de campo).
type WidthSources = (Option<usize>, Option<usize>);

/// `None` quando a largura continua vindo do mesmo lugar. A origem é comparada pelo campo casado, porque o índice dela
/// muda quando um campo entra ou sai antes.
fn width_source_change(
    old: &[Field],
    new: &[Field],
    pair: (usize, usize),
    pairs: &[(usize, usize)],
) -> Option<WidthSources> {
    let (old_source, new_source) = (old[pair.0].width_from, new[pair.1].width_from);
    let same = match (old_source, new_source) {
        (None, None) => true,
        (Some(a), Some(b)) => pairs.contains(&(a, b)),
        (Some(_), None) | (None, Some(_)) => false,
    };
    let offset = |fields: &[Field], source: Option<usize>| source.and_then(|i| fields.get(i)).map(|f| f.offset);
    (!same).then(|| (offset(old, old_source), offset(new, new_source)))
}

fn field_json(scope: &Scope, field: &Field) -> Value {
    scope.locate(json!({ "offset": field.offset, "width": field.width, "class": class_name(&field.semantics) }))
}

fn field_presence(kind: ChangeKind, field: &Field, scope: &Scope) -> Change {
    let description = field_json(scope, field);
    let (old, new) = if kind == ChangeKind::FieldRemoved {
        (description, Value::Null)
    } else {
        (Value::Null, description)
    };
    Change {
        kind,
        type_ref: None,
        old,
        new,
        breaking: true,
        uncertain: is_low_confidence(field),
        place: scope.place(field.offset),
        what: if kind == ChangeKind::FieldRemoved {
            "removed"
        } else {
            "added"
        }
        .to_string(),
        order: (field.offset, String::new()),
    }
}

fn is_low_confidence(field: &Field) -> bool {
    field.confidence.get() < UNCERTAIN_CONFIDENCE_BELOW
}

fn diff_field_pair(
    old: &Field,
    new: &Field,
    width_sources: Option<WidthSources>,
    scope: &Scope,
    emit: &mut impl FnMut(Change),
) {
    let uncertain = is_low_confidence(old) || is_low_confidence(new);
    let make =
        |kind: ChangeKind, breaking: bool, uncertain: bool, what: String, old_json: Value, new_json: Value| Change {
            kind,
            type_ref: None,
            old: scope.locate(old_json),
            new: scope.locate(new_json),
            breaking,
            uncertain,
            place: scope.place(old.offset),
            what,
            order: (old.offset, kind.as_str().to_string()),
        };
    if old.offset != new.offset {
        emit(make(
            ChangeKind::FieldMoved,
            true,
            uncertain,
            format!("moved to {}", new.offset),
            json!({ "offset": old.offset }),
            json!({ "offset": new.offset }),
        ));
    }
    if old.width != new.width {
        emit(make(
            ChangeKind::FieldWidthChanged,
            true,
            uncertain,
            format!("width {} -> {}", old.width, new.width),
            json!({ "offset": old.offset, "width": old.width }),
            json!({ "offset": new.offset, "width": new.width }),
        ));
    }
    if old.endianness != new.endianness {
        emit(make(
            ChangeKind::FieldEndiannessChanged,
            true,
            uncertain,
            format!("endianness {:?} -> {:?}", old.endianness, new.endianness).to_lowercase(),
            json!({ "offset": old.offset, "endianness": old.endianness }),
            json!({ "offset": new.offset, "endianness": new.endianness }),
        ));
    }
    if let Some((old_source, new_source)) = width_sources {
        let name = |source: Option<usize>| source.map_or_else(|| "none".to_string(), |at| format!("field at {at}"));
        emit(make(
            ChangeKind::FieldWidthSourceChanged,
            true,
            uncertain,
            format!("width source {} -> {}", name(old_source), name(new_source)),
            json!({ "offset": old.offset, "width_source_offset": old_source }),
            json!({ "offset": new.offset, "width_source_offset": new_source }),
        ));
    }
    if old.delimiter != new.delimiter {
        let name = |byte: Option<u8>| byte.map_or_else(|| "none".to_string(), |byte| hex_text(&[byte]));
        emit(make(
            ChangeKind::FieldDelimiterChanged,
            true,
            uncertain,
            format!("delimiter {} -> {}", name(old.delimiter), name(new.delimiter)),
            json!({ "offset": old.offset, "delimiter": old.delimiter.map(|byte| hex_text(&[byte])) }),
            json!({ "offset": new.offset, "delimiter": new.delimiter.map(|byte| hex_text(&[byte])) }),
        ));
    }
    let (old_class, new_class) = (class_name(&old.semantics), class_name(&new.semantics));
    if old_class != new_class {
        let one_unknown = old_class == "unknown" || new_class == "unknown";
        emit(make(
            ChangeKind::FieldClassChanged,
            !one_unknown,
            uncertain,
            format!("class {old_class} -> {new_class}"),
            json!({ "offset": old.offset, "class": old_class }),
            json!({ "offset": new.offset, "class": new_class }),
        ));
        return;
    }
    diff_values(old, new, uncertain, &make, emit);
    if old.rule != new.rule {
        emit(make(
            ChangeKind::FieldRuleChanged,
            true,
            uncertain,
            "rule changed".to_string(),
            json!({ "offset": old.offset, "rule": rule_json(old.rule.as_ref(), &old.semantics) }),
            json!({ "offset": new.offset, "rule": rule_json(new.rule.as_ref(), &new.semantics) }),
        ));
    }
}

fn rule_json(rule: Option<&FieldRule>, class: &SemanticClass) -> Value {
    match (rule, class) {
        (Some(rule), _) => serde_json::to_value(rule).unwrap_or(Value::Null),
        (None, SemanticClass::String { encoding }) => json!({ "encoding": encoding }),
        (None, _) => Value::Null,
    }
}

type Maker<'a> = dyn Fn(ChangeKind, bool, bool, String, Value, Value) -> Change + 'a;

/// Mudanças de valor dentro da mesma classe: constante, enumeração, variantes e a codificação do texto.
fn diff_values(old: &Field, new: &Field, uncertain: bool, make: &Maker<'_>, emit: &mut impl FnMut(Change)) {
    match (&old.semantics, &new.semantics) {
        (SemanticClass::Constant { value: a }, SemanticClass::Constant { value: b }) if a != b => {
            emit(make(
                ChangeKind::ConstantChanged,
                true,
                uncertain,
                format!("constant {} -> {}", hex_text(a), hex_text(b)),
                json!({ "offset": old.offset, "value": hex_text(a) }),
                json!({ "offset": new.offset, "value": hex_text(b) }),
            ));
        }
        (SemanticClass::Enumeration { values: a }, SemanticClass::Enumeration { values: b }) => {
            let width = old.width.max(1) * 2;
            let name = |value: &u64| format!("0x{value:0width$x}");
            diff_value_sets(old, new, uncertain, make, emit, a.iter().map(name), b.iter().map(name));
        }
        (SemanticClass::Variants { values: a }, SemanticClass::Variants { values: b }) => {
            diff_value_sets(
                old,
                new,
                uncertain,
                make,
                emit,
                a.iter().map(|v| hex_text(v)),
                b.iter().map(|v| hex_text(v)),
            );
        }
        (SemanticClass::String { encoding: a }, SemanticClass::String { encoding: b }) if a != b => {
            emit(make(
                ChangeKind::FieldRuleChanged,
                true,
                uncertain,
                "rule changed".to_string(),
                json!({ "offset": old.offset, "rule": { "encoding": a } }),
                json!({ "offset": new.offset, "rule": { "encoding": b } }),
            ));
        }
        _ => {}
    }
}

fn diff_value_sets(
    old: &Field,
    new: &Field,
    uncertain: bool,
    make: &Maker<'_>,
    emit: &mut impl FnMut(Change),
    old_values: impl Iterator<Item = String>,
    new_values: impl Iterator<Item = String>,
) {
    let old_set: BTreeSet<String> = old_values.collect();
    let new_set: BTreeSet<String> = new_values.collect();
    // Poucas mensagens sustentam o campo: o conjunto visto pode ser só o que a captura trouxe.
    let thin = old.evidence.len() < UNCERTAIN_EVIDENCE_BELOW || new.evidence.len() < UNCERTAIN_EVIDENCE_BELOW;
    let uncertain = uncertain || thin;
    let added: Vec<&String> = new_set.difference(&old_set).collect();
    let removed: Vec<&String> = old_set.difference(&new_set).collect();
    let join = |values: &[&String]| values.iter().map(|v| v.as_str()).collect::<Vec<_>>().join(", ");
    if !added.is_empty() {
        emit(make(
            ChangeKind::EnumValuesAdded,
            false,
            uncertain,
            format!("enumeration values added {}", join(&added)),
            json!({ "offset": old.offset }),
            json!({ "offset": new.offset, "values": added }),
        ));
    }
    if !removed.is_empty() {
        emit(make(
            ChangeKind::EnumValuesRemoved,
            true,
            uncertain,
            format!("enumeration values removed {}", join(&removed)),
            json!({ "offset": old.offset, "values": removed }),
            json!({ "offset": new.offset }),
        ));
    }
}

fn hex_text(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("0x{digits}")
}

// ---------------------------------------------------------------------------------------------------------------
// Estruturas aninhadas e corpo JSON

fn diff_structure(
    old: &Structure,
    new: &Structure,
    old_field: &Field,
    new_field: &Field,
    emit: &mut impl FnMut(Change),
) {
    let uncertain = is_low_confidence(old_field) || is_low_confidence(new_field);
    let container = |what: &str, old_json: Value, new_json: Value| Change {
        kind: ChangeKind::FieldRuleChanged,
        type_ref: None,
        old: json!({ "offset": old_field.offset, "structure": old_json }),
        new: json!({ "offset": new_field.offset, "structure": new_json }),
        breaking: true,
        uncertain,
        place: format!("field at {}", old_field.offset),
        what: what.to_string(),
        order: (old_field.offset, "structure".to_string()),
    };
    match (&old.shape, &new.shape) {
        (
            StructureShape::Tlv {
                tag: old_tag,
                length: old_length,
                nodes: old_nodes,
                ..
            },
            StructureShape::Tlv {
                tag: new_tag,
                length: new_length,
                nodes: new_nodes,
                ..
            },
        ) => {
            if old_tag != new_tag || old_length != new_length {
                let describe = |tag: &TagForm, length: &LengthForm| json!({ "tag": tag, "length": length });
                emit(container(
                    "structure tag or length form changed",
                    describe(old_tag, old_length),
                    describe(new_tag, new_length),
                ));
            }
            diff_nodes(old_nodes, new_nodes, old_field.offset, emit);
        }
        (StructureShape::Records { record: old_record, .. }, StructureShape::Records { record: new_record, .. }) => {
            let scope = Scope {
                label: Some(format!("records of field at {}", old_field.offset)),
            };
            diff_fields(old_record, new_record, &scope, emit);
        }
        _ => emit(container(
            "structure kind changed",
            json!(shape_name(&old.shape)),
            json!(shape_name(&new.shape)),
        )),
    }
}

fn shape_name(shape: &StructureShape) -> &'static str {
    match shape {
        StructureShape::Tlv { .. } => "tlv",
        StructureShape::Records { .. } => "records",
    }
}

fn node_class_name(class: Option<&NodeClass>) -> &'static str {
    match class {
        None => "block",
        Some(NodeClass::Constant { .. }) => "constant",
        Some(NodeClass::Enumeration { .. }) => "enumeration",
        Some(NodeClass::Counter) => "counter",
        Some(NodeClass::Echo { .. }) => "echo",
        Some(NodeClass::Identifier { .. }) => "identifier",
        Some(NodeClass::String { .. }) => "string",
        Some(NodeClass::Volatile) => "volatile",
        Some(NodeClass::Unknown) => "unknown",
    }
}

fn node_low_confidence(node: &StructureNode) -> bool {
    node.confidence.is_some_and(|c| c.get() < UNCERTAIN_CONFIDENCE_BELOW)
}

fn diff_nodes(old: &[StructureNode], new: &[StructureNode], container: usize, emit: &mut impl FnMut(Change)) {
    let new_by_path: BTreeMap<&str, &StructureNode> = new.iter().map(|node| (node.path.as_str(), node)).collect();
    let old_paths: HashSet<&str> = old.iter().map(|node| node.path.as_str()).collect();
    let place = |path: &str| format!("node {path} of field at {container}");
    let presence = |kind: ChangeKind, node: &StructureNode| {
        let description = json!({ "path": node.path, "class": node_class_name(node.class.as_ref()) });
        let (old_json, new_json) = if kind == ChangeKind::FieldRemoved {
            (description, Value::Null)
        } else {
            (Value::Null, description)
        };
        Change {
            kind,
            type_ref: None,
            old: old_json,
            new: new_json,
            breaking: true,
            uncertain: node_low_confidence(node),
            place: place(&node.path),
            what: if kind == ChangeKind::FieldRemoved {
                "removed"
            } else {
                "added"
            }
            .to_string(),
            order: (container, node.path.clone()),
        }
    };
    for node in old {
        let Some(other) = new_by_path.get(node.path.as_str()) else {
            emit(presence(ChangeKind::FieldRemoved, node));
            continue;
        };
        diff_node_pair(node, other, container, &place(&node.path), emit);
    }
    for node in new.iter().filter(|node| !old_paths.contains(node.path.as_str())) {
        emit(presence(ChangeKind::FieldAdded, node));
    }
}

fn diff_node_pair(
    old: &StructureNode,
    new: &StructureNode,
    container: usize,
    place: &str,
    emit: &mut impl FnMut(Change),
) {
    let uncertain = node_low_confidence(old) || node_low_confidence(new);
    let make =
        |kind: ChangeKind, breaking: bool, uncertain: bool, what: String, old_json: Value, new_json: Value| Change {
            kind,
            type_ref: None,
            old: old_json,
            new: new_json,
            breaking,
            uncertain,
            place: place.to_string(),
            what,
            order: (container, format!("{}/{}", old.path, kind.as_str())),
        };
    let (old_class, new_class) = (node_class_name(old.class.as_ref()), node_class_name(new.class.as_ref()));
    if old_class != new_class {
        let one_unknown = old_class == "unknown" || new_class == "unknown";
        emit(make(
            ChangeKind::FieldClassChanged,
            !one_unknown,
            uncertain,
            format!("class {old_class} -> {new_class}"),
            json!({ "path": old.path, "class": old_class }),
            json!({ "path": new.path, "class": new_class }),
        ));
        return;
    }
    if old.occurs != new.occurs {
        emit(make(
            ChangeKind::FieldRuleChanged,
            true,
            uncertain,
            "occurrence changed".to_string(),
            json!({ "path": old.path, "occurs": old.occurs }),
            json!({ "path": new.path, "occurs": new.occurs }),
        ));
    }
    match (&old.class, &new.class) {
        (Some(NodeClass::Constant { value: a }), Some(NodeClass::Constant { value: b })) if a != b => {
            emit(make(
                ChangeKind::ConstantChanged,
                true,
                uncertain,
                format!("constant {} -> {}", hex_text(a), hex_text(b)),
                json!({ "path": old.path, "value": hex_text(a) }),
                json!({ "path": new.path, "value": hex_text(b) }),
            ));
        }
        (Some(NodeClass::Enumeration { values: a }), Some(NodeClass::Enumeration { values: b })) => {
            let old_set: BTreeSet<String> = a.iter().map(|v| hex_text(v)).collect();
            let new_set: BTreeSet<String> = b.iter().map(|v| hex_text(v)).collect();
            let thin = old.evidence.len() < UNCERTAIN_EVIDENCE_BELOW || new.evidence.len() < UNCERTAIN_EVIDENCE_BELOW;
            let uncertain = uncertain || thin;
            let added: Vec<&String> = new_set.difference(&old_set).collect();
            let removed: Vec<&String> = old_set.difference(&new_set).collect();
            if !added.is_empty() {
                emit(make(
                    ChangeKind::EnumValuesAdded,
                    false,
                    uncertain,
                    format!(
                        "enumeration values added {}",
                        added.iter().map(|v| v.as_str()).collect::<Vec<_>>().join(", ")
                    ),
                    json!({ "path": old.path }),
                    json!({ "path": new.path, "values": added }),
                ));
            }
            if !removed.is_empty() {
                emit(make(
                    ChangeKind::EnumValuesRemoved,
                    true,
                    uncertain,
                    format!(
                        "enumeration values removed {}",
                        removed.iter().map(|v| v.as_str()).collect::<Vec<_>>().join(", ")
                    ),
                    json!({ "path": old.path, "values": removed }),
                    json!({ "path": new.path }),
                ));
            }
        }
        (Some(a @ NodeClass::Echo { .. }), Some(b @ NodeClass::Echo { .. })) if a != b => {
            emit(make(
                ChangeKind::FieldRuleChanged,
                true,
                uncertain,
                "rule changed".to_string(),
                json!({ "path": old.path, "rule": a }),
                json!({ "path": new.path, "rule": b }),
            ));
        }
        (Some(a @ NodeClass::Identifier { .. }), Some(b @ NodeClass::Identifier { .. }))
        | (Some(a @ NodeClass::String { .. }), Some(b @ NodeClass::String { .. }))
            if a != b =>
        {
            emit(make(
                ChangeKind::FieldRuleChanged,
                true,
                uncertain,
                "rule changed".to_string(),
                json!({ "path": old.path, "rule": a }),
                json!({ "path": new.path, "rule": b }),
            ));
        }
        _ => {}
    }
}

/// O esquema do corpo JSON como uma regra só: caminhos, tipos, opcionalidade e classes, sem as faixas, a confiança
/// nem a evidência, que mudam de uma captura para outra da mesma versão.
fn body_signature(body: &MessageBody) -> BTreeMap<String, Value> {
    body.schema
        .json_fields()
        .iter()
        .map(|field| (field.path.clone(), json_field_signature(field)))
        .collect()
}

fn json_field_signature(field: &JsonField) -> Value {
    let class = match &field.semantics {
        // Os valores de uma enumeração e de uma constante são o que a captura trouxe.
        JsonClass::Constant { .. } => json!("constant"),
        JsonClass::Enumeration { .. } => json!("enumeration"),
        other => serde_json::to_value(other).unwrap_or(Value::Null),
    };
    json!({ "type": field.json_type, "optional": field.optional, "class": class })
}

fn diff_body(
    old: &MessageBody,
    new: &MessageBody,
    old_field: &Field,
    new_field: &Field,
    emit: &mut impl FnMut(Change),
) {
    let (old_signature, new_signature) = (body_signature(old), body_signature(new));
    if old_signature == new_signature {
        return;
    }
    // Só os caminhos que mudaram e só em confiança: um caminho de pouca confiança não faz o corpo mudar de verdade.
    let confidence = |body: &MessageBody, path: &str| {
        body.schema
            .json_fields()
            .iter()
            .find(|field| field.path == path)
            .map_or(1.0, |field| field.confidence.get())
    };
    let changed: Vec<&String> = old_signature
        .keys()
        .chain(new_signature.keys())
        .filter(|path| old_signature.get(*path) != new_signature.get(*path))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let uncertain = is_low_confidence(old_field)
        || is_low_confidence(new_field)
        || changed.iter().any(|path| {
            confidence(old, path) < UNCERTAIN_CONFIDENCE_BELOW || confidence(new, path) < UNCERTAIN_CONFIDENCE_BELOW
        });
    emit(Change {
        kind: ChangeKind::FieldRuleChanged,
        type_ref: None,
        old: json!({ "offset": old_field.offset, "body_paths": old_signature.len() }),
        new: json!({ "offset": new_field.offset, "body_paths": new_signature.len(), "changed": changed }),
        breaking: true,
        uncertain,
        place: format!("field at {}", old_field.offset),
        what: "JSON body schema changed".to_string(),
        order: (old_field.offset, "body".to_string()),
    });
}

// ---------------------------------------------------------------------------------------------------------------
// Enquadramento

/// Uma mudança por sentido cujo enquadramento deixou de separar as mensagens do mesmo jeito: um cliente da versão
/// antiga passa a cortar o fluxo no lugar errado.
fn framing_changes(old: &Spec, new: &Spec) -> Vec<Change> {
    let directions = |spec: &Spec| {
        let framing = spec.framing.clone().unwrap_or_default();
        [("to_device", framing.to_device), ("from_device", framing.from_device)]
    };
    directions(old)
        .into_iter()
        .zip(directions(new))
        .enumerate()
        .filter(|(_, ((_, a), (_, b)))| comparable_framing(a.as_ref()) != comparable_framing(b.as_ref()))
        .map(|(position, ((direction, a), (_, b)))| {
            let (old_name, new_name) = (framing_name(a.as_ref()), framing_name(b.as_ref()));
            Change {
                kind: ChangeKind::FramingChanged,
                type_ref: None,
                old: json!({ "direction": direction, "framing": a }),
                new: json!({ "direction": direction, "framing": b }),
                breaking: true,
                uncertain: false,
                place: direction.to_string(),
                what: if old_name == new_name {
                    format!("{old_name} parameters changed")
                } else {
                    format!("{old_name} -> {new_name}")
                },
                order: (position, String::new()),
            }
        })
        .collect()
}

/// Os nomes dos cabeçalhos de tamanho e de transferência valem sem diferenciar maiúsculas.
fn comparable_framing(framing: Option<&StreamFraming>) -> Option<StreamFraming> {
    let mut framing = framing.cloned();
    match &mut framing {
        Some(
            StreamFraming::HeaderBlock {
                length_header,
                transfer_header,
            }
            | StreamFraming::InterleavedHeaderBlock {
                length_header,
                transfer_header,
                ..
            },
        ) => {
            for name in [length_header, transfer_header].into_iter().flatten() {
                name.make_ascii_lowercase();
            }
        }
        Some(StreamFraming::StatusByte(_)) | None => {}
    }
    framing
}

fn framing_name(framing: Option<&StreamFraming>) -> &'static str {
    match framing {
        Some(StreamFraming::HeaderBlock { .. }) => "header_block",
        Some(StreamFraming::InterleavedHeaderBlock { .. }) => "interleaved_header_block",
        Some(StreamFraming::StatusByte(_)) => "status_byte",
        None => "none",
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Transições

/// Uma aresta da conversa: um pedido e o pedido seguinte (`None` no início da conversa). As respostas ficam de fora:
/// a máquina do `infer` as tem como transições e funde estados, o que criaria arestas que nenhuma conversa percorreu.
type Edge = (Option<TypeRef>, TypeRef);

/// Pedidos que podem sair de `from` depois de seguir só transições que não são pedidos (as respostas).
fn next_requests(machine: &StateMachine, from: &str, reference: &impl Fn(&str) -> Option<TypeRef>) -> Vec<TypeRef> {
    let mut seen: BTreeSet<&str> = BTreeSet::from([from]);
    let mut pending = vec![from];
    let mut requests = Vec::new();
    while let Some(state) = pending.pop() {
        for transition in machine.transitions.iter().filter(|transition| transition.from == state) {
            let Some(type_ref) = reference(&transition.message_type) else {
                continue;
            };
            if type_ref.role == MessageRole::Request {
                requests.push(type_ref);
            } else if seen.insert(transition.to.as_str()) {
                pending.push(transition.to.as_str());
            }
        }
    }
    requests
}

fn edges(machine: &StateMachine, matching: &Matching, side: Side) -> BTreeSet<Edge> {
    let reference = |id: &str| matching.ref_of(side, id).cloned();
    let mut found = BTreeSet::new();
    for next in next_requests(machine, &machine.initial, &reference) {
        found.insert((None, next));
    }
    for transition in &machine.transitions {
        let Some(previous) =
            reference(&transition.message_type).filter(|type_ref| type_ref.role == MessageRole::Request)
        else {
            continue;
        };
        for next in next_requests(machine, &transition.to, &reference) {
            found.insert((Some(previous.clone()), next));
        }
    }
    found
}

fn transition_changes(old: &Spec, new: &Spec, matching: &Matching) -> Vec<Change> {
    let (Some(old_machine), Some(new_machine)) = (&old.states, &new.states) else {
        return Vec::new();
    };
    let old_edges = edges(old_machine, matching, Side::Old);
    let new_edges = edges(new_machine, matching, Side::New);
    let describe = |edge: &Edge| {
        let previous = edge.0.as_ref().map_or_else(|| "start".to_string(), ToString::to_string);
        json!({ "previous": previous, "next": edge.1.to_string() })
    };
    let change = |kind: ChangeKind, edge: &Edge, breaking: bool| {
        let (old_json, new_json) = if kind == ChangeKind::TransitionRemoved {
            (describe(edge), Value::Null)
        } else {
            (Value::Null, describe(edge))
        };
        let previous = edge.0.as_ref().map_or_else(|| "start".to_string(), ToString::to_string);
        Change {
            kind,
            type_ref: None,
            old: old_json,
            new: new_json,
            breaking,
            uncertain: false,
            place: format!("{previous} -> {}", edge.1),
            what: String::new(),
            order: (0, format!("{previous} -> {}", edge.1)),
        }
    };
    let removed = old_edges
        .difference(&new_edges)
        .map(|edge| change(ChangeKind::TransitionRemoved, edge, true));
    let added = new_edges
        .difference(&old_edges)
        .map(|edge| change(ChangeKind::TransitionAdded, edge, false));
    removed.chain(added).collect()
}

#[cfg(test)]
mod tests;
