//! Ligação entre escrita e leitura: acha, na ordem de chegada, o valor de um campo de um pedido que depois aparece, e
//! só depois, num campo da resposta de outro tipo. O que sustenta a ligação é a mudança: a leitura anterior do campo
//! devolvia outro valor, a escrita trouxe o novo e a leitura seguinte devolveu esse.

use std::collections::{BTreeMap, BTreeSet};

use camazotz_capture::SessionId;
use camazotz_spec::{DataRef, DataTarget, JsonClass, MessageRole, SemanticClass, Spec};

use crate::flow::Flow;
use crate::json_fields::parse_body;
use crate::message_types::TypeAnalysis;

/// Quantas mensagens à frente de uma escrita uma leitura ainda pode refleti-la.
const LOOKAHEAD: usize = 12;

/// Largura máxima de um campo binário que vira valor guardado: acima disso é bloco de dados, não registrador.
const MAX_FIELD_WIDTH: usize = 16;

/// Um valor lido de uma mensagem: onde estava e os bytes (o JSON escalar vem em texto canônico).
pub(crate) type Located = (DataTarget, Vec<u8>);

/// O que a busca achou para um par (campo escrito, campo lido).
#[derive(Debug, Default)]
pub(crate) struct Hits {
    /// Pares (índice da escrita, índice da leitura) que mostram a mudança.
    pub pairs: Vec<(usize, usize)>,
    pub values: BTreeSet<Vec<u8>>,
}

/// Valores dos campos de `message` que podem ser guardados, achados pela especificação. Campo dinâmico (contador,
/// timestamp, eco, tamanho, checksum, id de sessão) e constante não carregam dado do dispositivo.
pub(crate) fn locate(spec: &Spec, kind: usize, bytes: &[u8], session: SessionId) -> Vec<Located> {
    let message = &spec.messages[kind];
    let Some(layout) = message.resolved(bytes) else {
        return Vec::new();
    };
    let body = spec.bodies.iter().find(|body| body.message == message.id);
    let mut found = Vec::new();
    for (index, field) in layout.fields.iter().enumerate() {
        let Some(slice) = bytes.get(field.offset..field.offset + field.width) else {
            continue;
        };
        if body.is_some_and(|body| body.field == index) {
            let Some(parsed) = bytes.get(field.offset..).and_then(|rest| parse_body(rest, 0, session)) else {
                continue;
            };
            let schema = body.map(|body| body.schema.json_fields()).unwrap_or_default();
            for json in schema.iter().filter(|json| is_data_class(&json.semantics)) {
                if json.path.contains("[]") {
                    continue;
                }
                if let Some(value) = parsed.scalar(&json.path) {
                    found.push((
                        DataTarget::Json {
                            path: json.path.clone(),
                        },
                        value.to_string().into_bytes(),
                    ));
                }
            }
        } else if message.fields[index].delimiter.is_none()
            && field.width <= MAX_FIELD_WIDTH
            && matches!(
                message.fields[index].semantics,
                SemanticClass::Unknown | SemanticClass::Enumeration { .. }
            )
        {
            found.push((DataTarget::Field { index }, slice.to_vec()));
        }
    }
    found
}

fn is_data_class(class: &JsonClass) -> bool {
    matches!(class, JsonClass::Unknown | JsonClass::Enumeration { .. })
}

/// Uma escrita à espera de uma leitura que a reflita.
struct Pending {
    message: usize,
    kind: usize,
    session: SessionId,
    age: usize,
    values: Vec<Located>,
}

/// Percorre as mensagens na ordem dada e junta, por par de campos, as vezes em que a leitura mostrou o valor escrito.
pub(crate) fn find_links(
    spec: &Spec,
    flows: &[Flow],
    types: &TypeAnalysis,
    order: &[usize],
) -> BTreeMap<(DataRef, DataRef), Hits> {
    let mut kind_of: Vec<Option<usize>> = vec![None; types.messages.len()];
    for (kind, inferred) in types.types.iter().enumerate() {
        for message in &inferred.messages {
            if let Some(slot) = kind_of.get_mut(*message) {
                *slot = Some(kind);
            }
        }
    }
    let mut last_read: BTreeMap<DataRef, Vec<u8>> = BTreeMap::new();
    let mut pending: Vec<Pending> = Vec::new();
    let mut found: BTreeMap<(DataRef, DataRef), Hits> = BTreeMap::new();

    for &message in order {
        let (Some(reference), Some(kind)) = (types.messages.get(message), kind_of.get(message).copied().flatten())
        else {
            continue;
        };
        // O tipo da spec e o inferido têm a mesma ordem (a spec nasce de `types.types`).
        let Some(spec_type) = spec.messages.get(kind) else {
            continue;
        };
        let bytes = &flows[reference.flow].data[reference.range.clone()];
        let values = locate(spec, kind, bytes, reference.session);
        match spec_type.role {
            MessageRole::Request => {
                for earlier in pending
                    .iter_mut()
                    .filter(|earlier| earlier.session == reference.session)
                {
                    earlier.age += 1;
                }
                pending.retain(|earlier| earlier.age < LOOKAHEAD);
                if !values.is_empty() {
                    pending.push(Pending {
                        message,
                        kind,
                        session: reference.session,
                        age: 0,
                        values,
                    });
                }
            }
            MessageRole::Response => {
                let answers = spec_type.responds_to.as_deref();
                for write in pending.iter().filter(|write| write.session == reference.session) {
                    // A resposta do próprio pedido de escrita ecoa o valor: não é uma leitura dele.
                    if answers == Some(spec.messages[write.kind].id.as_str()) {
                        continue;
                    }
                    for (write_target, written) in &write.values {
                        for (read_target, read) in &values {
                            let key = DataRef {
                                message: spec_type.id.clone(),
                                target: read_target.clone(),
                            };
                            let changed = last_read.get(&key).is_some_and(|before| before != read);
                            if read == written && changed {
                                let write_ref = DataRef {
                                    message: spec.messages[write.kind].id.clone(),
                                    target: write_target.clone(),
                                };
                                let hits = found.entry((write_ref, key)).or_default();
                                hits.pairs.push((write.message, message));
                                hits.values.insert(written.clone());
                            }
                        }
                    }
                }
                for (target, value) in values {
                    last_read.insert(
                        DataRef {
                            message: spec_type.id.clone(),
                            target,
                        },
                        value,
                    );
                }
            }
        }
    }
    found
}
