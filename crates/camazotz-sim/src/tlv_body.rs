//! Estrutura TLV dentro de uma mensagem: o simulador lê a árvore de blocos gravada, troca só o valor das folhas
//! dinâmicas (`echo`, `counter`) e recodifica de baixo para cima, de modo que o comprimento de cada bloco
//! acompanhe o valor novo (forma curta, `0x81`, `0x82`...). Bloco que não mudou de tamanho sai com os mesmos bytes
//! de comprimento da gravação.
//!
//! A estrutura ocupa do início do campo `Structure::field` até o fim da mensagem. Só `echo` e `counter` são
//! regenerados; as demais classes saem como gravadas. Tabelas de registros (`records`) são repetidas como gravadas.
//! A exceção é o bloco construído que a resposta gravada copiou inteiro do pedido gravado: ele passa a levar o do
//! pedido atual, porque a especificação não descreve cópia de bloco e a troca gravada é a prova dela.

use std::collections::{BTreeMap, HashSet};

use camazotz_spec::{
    Endianness, LengthForm, MessageType, NodeClass, Structure, StructureNode, StructureShape, TagForm,
    base128_tag_width, normalized_path, path_matches,
};

use crate::dynamic::RuleError;
use crate::json_body::Patched;

/// Mais fundo que isso a spec não vale (`MAX_STRUCTURE_DEPTH`); o leitor recusa descer.
const MAX_DEPTH: usize = camazotz_spec::MAX_STRUCTURE_DEPTH;
/// Maior número de blocos lidos de uma mensagem.
const MAX_BLOCKS: usize = 4096;

/// Como uma folha é reescrita.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Dynamic {
    /// Copia a folha `request_path` do pedido.
    EchoNode(String),
    /// Copia o campo `request_field` do pedido.
    EchoField(usize),
    /// Valor = valor da primeira amostra + mensagens já emitidas, na largura gravada.
    Counter { start: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Shape {
    tag: TagForm,
    length: LengthForm,
}

/// A estrutura do pedido: de onde copiar um eco.
#[derive(Debug, Clone)]
struct RequestSide {
    message: MessageType,
    offset: usize,
    shape: Shape,
    constructed: HashSet<String>,
}

/// Plano de reescrita da estrutura TLV de um tipo de mensagem.
#[derive(Debug, Clone)]
pub(crate) struct TlvPlan {
    offset: usize,
    shape: Shape,
    constructed: HashSet<String>,
    leaves: BTreeMap<String, Dynamic>,
    request: Option<RequestSide>,
}

/// Um bloco lido, com o cabeçalho como foi gravado.
#[derive(Debug, Clone)]
struct Block {
    tag: Vec<u8>,
    /// Comprimento como gravado e o tamanho que ele declarava.
    length_bytes: Vec<u8>,
    recorded_size: usize,
    body: Body,
}

#[derive(Debug, Clone)]
enum Body {
    Leaf(Vec<u8>),
    Constructed(Vec<Block>),
}

fn constructed_paths(nodes: &[StructureNode]) -> HashSet<String> {
    nodes
        .iter()
        .filter(|node| node.constructed)
        .map(|node| normalized_path(&node.path))
        .collect()
}

fn tlv_of(structure: &Structure) -> Option<(Shape, &[StructureNode])> {
    match &structure.shape {
        StructureShape::Tlv { tag, length, nodes, .. } => Some((
            Shape {
                tag: *tag,
                length: *length,
            },
            nodes,
        )),
        StructureShape::Records { .. } => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl TlvPlan {
    /// Monta o plano; `None` quando a estrutura não tem folha a regenerar. `samples` são as mensagens gravadas do tipo
    /// (a primeira dá o ponto de partida dos contadores); `requests` são os tipos de pedido que o tipo responde, cada um
    /// com a estrutura dele.
    pub(crate) fn build(
        structure: &Structure,
        message: &MessageType,
        samples: &[&[u8]],
        requests: &[(&MessageType, &Structure)],
    ) -> Option<Self> {
        let (shape, nodes) = tlv_of(structure)?;
        let offset = message.fields.get(structure.field)?.offset;
        let constructed = constructed_paths(nodes);
        let first = samples.first().and_then(|sample| {
            let region = sample.get(offset..)?;
            let blocks = parse(region, shape, &constructed).ok()?;
            let mut found = BTreeMap::new();
            collect_first(&blocks, "", &mut found);
            Some(found)
        });
        let mut leaves = BTreeMap::new();
        for node in nodes.iter().filter(|node| !node.constructed) {
            let dynamic = match &node.class {
                Some(NodeClass::Echo {
                    request_path: Some(path),
                    ..
                }) if !requests.is_empty() => Some(Dynamic::EchoNode(normalized_path(path))),
                Some(NodeClass::Echo {
                    request_field: Some(index),
                    ..
                }) if requests.len() == 1 => Some(Dynamic::EchoField(*index)),
                Some(NodeClass::Counter) => first
                    .as_ref()
                    .and_then(|found| found.get(&normalized_path(&node.path)))
                    .filter(|value| (1..=8).contains(&value.len()))
                    .map(|value| Dynamic::Counter { start: be_value(value) }),
                _ => None,
            };
            if let Some(dynamic) = dynamic {
                leaves.insert(normalized_path(&node.path), dynamic);
            }
        }
        if leaves.is_empty() {
            return None;
        }
        let request = request_side(requests);
        Some(Self {
            offset,
            shape,
            constructed,
            leaves,
            request,
        })
    }

    /// Reescreve as folhas dinâmicas de `recorded` e os blocos que ela copiou de `recorded_request`, o pedido gravado
    /// que ela respondeu. Erro quando a gravada deixa de fechar como a estrutura, o eco não acha o valor no pedido ou
    /// um comprimento fixo não comporta o valor novo.
    pub(crate) fn apply(
        &self,
        recorded: &[u8],
        request: Option<&[u8]>,
        recorded_request: Option<&[u8]>,
        emitted: u64,
    ) -> Result<Patched, RuleError> {
        let region = recorded.get(self.offset..).ok_or(RuleError)?;
        let mut blocks = parse(region, self.shape, &self.constructed)?;
        if let Some((before, now)) = recorded_request.zip(request) {
            self.copy_request_blocks(&mut blocks, before, now)?;
        }
        let asked = self.request_values(request)?;
        let mut out = recorded[..self.offset].to_vec();
        self.write(&blocks, &asked, emitted, &mut out)?;
        let delta = isize::try_from(out.len()).map_err(|_| RuleError)?
            - isize::try_from(recorded.len()).map_err(|_| RuleError)?;
        Ok(Patched {
            bytes: out,
            boundary: recorded.len(),
            delta,
        })
    }

    /// Troca o conteúdo de cada bloco de `blocks` igual a um bloco construído de `before` pelo do mesmo bloco de
    /// `now`. O bloco trocado vira folha: o que há dentro dele já é o do pedido atual.
    fn copy_request_blocks(&self, blocks: &mut [Block], before: &[u8], now: &[u8]) -> Result<(), RuleError> {
        let Some(side) = &self.request else {
            return Ok(());
        };
        let contents = |bytes: &[u8]| -> Result<Vec<(String, Vec<u8>)>, RuleError> {
            let blocks = parse(
                bytes.get(side.offset..).ok_or(RuleError)?,
                side.shape,
                &side.constructed,
            )?;
            let mut found = Vec::new();
            collect_blocks(side.shape, &blocks, "", &mut found)?;
            Ok(found)
        };
        substitute(self.shape, blocks, "", &contents(before)?, &contents(now)?)
    }

    /// Os caminhos, no pedido, dos blocos que `response` copiou inteiros de `request`.
    pub(crate) fn copied_blocks(&self, request: &[u8], response: &[u8]) -> Vec<String> {
        let Some(side) = &self.request else {
            return Vec::new();
        };
        let contents = |bytes: &[u8], offset: usize, shape: Shape, constructed: &HashSet<String>| {
            let blocks = parse(bytes.get(offset..)?, shape, constructed).ok()?;
            let mut found = Vec::new();
            collect_blocks(shape, &blocks, "", &mut found).ok()?;
            Some(found)
        };
        let asked = contents(request, side.offset, side.shape, &side.constructed);
        let answered = contents(response, self.offset, self.shape, &self.constructed);
        let Some((asked, answered)) = asked.zip(answered) else {
            return Vec::new();
        };
        asked
            .into_iter()
            .filter(|(path, value)| {
                !value.is_empty()
                    && answered
                        .iter()
                        .any(|(candidate, copy)| copy == value && same_place(candidate, path))
            })
            .map(|(path, _)| path)
            .collect()
    }

    /// Se `response` devolve, em toda folha de eco de nó que ela traz, o valor que `request` mandou (uma folha opcional
    /// ausente não reprova, mas ao menos uma precisa estar); `None` quando o tipo não ecoa nó ou alguma das mensagens
    /// não fecha. Diz de que pedido gravado é uma resposta que chegou fora de ordem.
    pub(crate) fn echoes_request(&self, request: &[u8], response: &[u8]) -> Option<bool> {
        let asked = self.request_values(Some(request)).ok()?;
        let region = response.get(self.offset..)?;
        let mut answered = BTreeMap::new();
        collect_first(&parse(region, self.shape, &self.constructed).ok()?, "", &mut answered);
        let mut echoes = self.leaves.iter().filter_map(|(path, dynamic)| match dynamic {
            Dynamic::EchoNode(pattern) => Some((path, pattern)),
            Dynamic::EchoField(_) | Dynamic::Counter { .. } => None,
        });
        let first = echoes.next()?;
        let mut present = std::iter::once(first)
            .chain(echoes)
            .filter_map(|(path, pattern)| Some((answered.get(path)?, pattern)))
            .peekable();
        let any = present.peek().is_some();
        Some(any && present.all(|(value, pattern)| asked.node(pattern) == Some(value)))
    }

    /// `bytes` com as folhas dinâmicas vazias (o prefixo antes da estrutura fica como está); `None` quando a região
    /// não fecha como a estrutura. Serve para comparar a resposta gerada com a gravada sem as folhas que mudam de
    /// valor e de largura.
    pub(crate) fn masked(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let blocks = parse(bytes.get(self.offset..)?, self.shape, &self.constructed).ok()?;
        let mut out = bytes[..self.offset].to_vec();
        encode(self.shape, &blocks, "", &mut out, &mut |path, _| {
            Ok(self.leaves.contains_key(path).then(Vec::new))
        })
        .ok()?;
        Some(out)
    }

    /// Os valores do pedido de que o eco precisa; vazio quando nenhuma folha ecoa.
    fn request_values(&self, request: Option<&[u8]>) -> Result<Requested, RuleError> {
        let mut asked = Requested::default();
        if !self
            .leaves
            .values()
            .any(|dynamic| matches!(dynamic, Dynamic::EchoNode(_) | Dynamic::EchoField(_)))
        {
            return Ok(asked);
        }
        let (side, bytes) = self.request.as_ref().zip(request).ok_or(RuleError)?;
        let region = bytes.get(side.offset..).ok_or(RuleError)?;
        let blocks = parse(region, side.shape, &side.constructed)?;
        collect_first(&blocks, "", &mut asked.nodes);
        for dynamic in self.leaves.values() {
            if let Dynamic::EchoField(index) = dynamic {
                let span = side.message.field_span(bytes, *index).ok_or(RuleError)?;
                asked.fields.insert(*index, bytes.get(span).ok_or(RuleError)?.to_vec());
            }
        }
        Ok(asked)
    }

    fn write(&self, blocks: &[Block], asked: &Requested, emitted: u64, out: &mut Vec<u8>) -> Result<(), RuleError> {
        encode(self.shape, blocks, "", out, &mut |path, value| {
            self.leaves
                .get(path)
                .map(|dynamic| replacement(dynamic, value.len(), asked, emitted))
                .transpose()
        })
    }
}

/// O conteúdo de um bloco construído como foi gravado.
fn content_of(shape: Shape, children: &[Block], path: &str) -> Result<Vec<u8>, RuleError> {
    let mut out = Vec::new();
    encode(shape, children, path, &mut out, &mut |_, _| Ok(None))?;
    Ok(out)
}

/// (caminho, conteúdo) de todo bloco construído, em ordem do documento.
fn collect_blocks(
    shape: Shape,
    blocks: &[Block],
    parent: &str,
    found: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), RuleError> {
    for block in blocks {
        if let Body::Constructed(children) = &block.body {
            let path = format!("{parent}/{}", hex(&block.tag));
            found.push((path.clone(), content_of(shape, children, &path)?));
            collect_blocks(shape, children, &path, found)?;
        }
    }
    Ok(())
}

/// Se os dois caminhos nomeiam o mesmo bloco sob operações diferentes: mesma profundidade, raiz e tag final. A raiz
/// sozinha é a mensagem inteira e não conta.
fn same_place(response: &str, request: &str) -> bool {
    let (response, request): (Vec<&str>, Vec<&str>) = (response.split('/').collect(), request.split('/').collect());
    // O primeiro pedaço é o vazio antes da barra.
    response.len() > 2
        && response.len() == request.len()
        && response[1] == request[1]
        && response.last() == request.last()
}

fn substitute(
    shape: Shape,
    blocks: &mut [Block],
    parent: &str,
    before: &[(String, Vec<u8>)],
    now: &[(String, Vec<u8>)],
) -> Result<(), RuleError> {
    for block in blocks {
        let path = format!("{parent}/{}", hex(&block.tag));
        let Body::Constructed(children) = &mut block.body else {
            continue;
        };
        let content = content_of(shape, children, &path)?;
        let source = before
            .iter()
            .find(|(asked, value)| !content.is_empty() && *value == content && same_place(&path, asked));
        match source.and_then(|(asked, _)| now.iter().find(|(candidate, _)| candidate == asked)) {
            Some((_, value)) => block.body = Body::Leaf(value.clone()),
            None => substitute(shape, children, &path, before, now)?,
        }
    }
    Ok(())
}

/// De onde copiar um eco. Com vários tipos de pedido, todos precisam começar a estrutura no mesmo lugar e do mesmo
/// jeito; os blocos construídos de todos valem, já que a tag que separa os tipos muda o caminho.
fn request_side(requests: &[(&MessageType, &Structure)]) -> Option<RequestSide> {
    let sides: Option<Vec<RequestSide>> = requests
        .iter()
        .map(|(message, structure)| {
            let (shape, nodes) = tlv_of(structure)?;
            Some(RequestSide {
                message: (*message).clone(),
                offset: message.fields.get(structure.field)?.offset,
                shape,
                constructed: constructed_paths(nodes),
            })
        })
        .collect();
    let mut sides = sides?.into_iter();
    let mut first = sides.next()?;
    for other in sides {
        if other.offset != first.offset || other.shape != first.shape {
            return None;
        }
        first.constructed.extend(other.constructed);
    }
    Some(first)
}

/// Troca de uma folha: recebe o caminho e o valor e devolve o valor novo, quando há.
type Replace<'a> = dyn FnMut(&str, &[u8]) -> Result<Option<Vec<u8>>, RuleError> + 'a;

/// Recodifica `blocks`; `replace` recebe o caminho e o valor de cada folha na primeira ocorrência entre irmãos de
/// mesma tag e devolve o valor novo, quando há. O comprimento de bloco que não mudou sai como foi gravado.
fn encode(
    shape: Shape,
    blocks: &[Block],
    parent: &str,
    out: &mut Vec<u8>,
    replace: &mut Replace,
) -> Result<(), RuleError> {
    encode_in(shape, blocks, parent, out, replace, &mut HashSet::new())
}

/// `done` guarda os caminhos já trocados: só a primeira ocorrência do documento vale, também entre pais repetidos.
fn encode_in(
    shape: Shape,
    blocks: &[Block],
    parent: &str,
    out: &mut Vec<u8>,
    replace: &mut Replace,
    done: &mut HashSet<String>,
) -> Result<(), RuleError> {
    let mut seen: BTreeMap<&[u8], usize> = BTreeMap::new();
    let length_of = |block: &Block, size: usize| -> Result<Vec<u8>, RuleError> {
        if size == block.recorded_size {
            return Ok(block.length_bytes.clone());
        }
        encode_length(shape.length, size)
    };
    for block in blocks {
        let path = format!("{parent}/{}", hex(&block.tag));
        let occurrence = seen.entry(block.tag.as_slice()).or_insert(0);
        let first = *occurrence == 0;
        *occurrence += 1;
        match &block.body {
            Body::Leaf(value) => {
                let replaced = if first && done.insert(path.clone()) {
                    replace(&path, value)?
                } else {
                    None
                };
                let value = replaced.as_deref().unwrap_or(value);
                out.extend_from_slice(&block.tag);
                out.extend_from_slice(&length_of(block, value.len())?);
                out.extend_from_slice(value);
            }
            Body::Constructed(children) => {
                let mut inner = Vec::new();
                encode_in(shape, children, &path, &mut inner, replace, done)?;
                out.extend_from_slice(&block.tag);
                out.extend_from_slice(&length_of(block, inner.len())?);
                out.extend_from_slice(&inner);
            }
        }
    }
    Ok(())
}

/// A árvore TLV de um pedido, lida por [`RequestKey::parse`].
#[derive(Debug)]
pub(crate) struct ParsedRequest(Vec<Block>);

/// Chave de um pedido que tem eco de folha: o pedido sem o valor dessas folhas, para que pedidos que só diferem no
/// id (inclusive de outra largura) contem como o mesmo conteúdo.
#[derive(Debug, Clone)]
pub(crate) struct RequestKey {
    offset: usize,
    shape: Shape,
    constructed: HashSet<String>,
    echoed: HashSet<String>,
}

impl RequestKey {
    /// `None` quando nenhuma resposta ecoa uma folha deste pedido. `responses` são as estruturas dos tipos de resposta.
    pub(crate) fn build<'a>(
        structure: &Structure,
        message: &MessageType,
        responses: impl Iterator<Item = &'a Structure>,
    ) -> Option<Self> {
        let (shape, nodes) = tlv_of(structure)?;
        let echoed: HashSet<String> = responses
            .filter_map(|response| match &response.shape {
                StructureShape::Tlv { nodes, .. } => Some(nodes),
                StructureShape::Records { .. } => None,
            })
            .flatten()
            .filter_map(|node| match &node.class {
                Some(NodeClass::Echo {
                    request_path: Some(path),
                    ..
                }) => Some(normalized_path(path)),
                _ => None,
            })
            .collect();
        (!echoed.is_empty()).then_some(Self {
            offset: message.fields.get(structure.field)?.offset,
            shape,
            constructed: constructed_paths(nodes),
            echoed,
        })
    }

    /// Onde a estrutura começa na mensagem: o que vem antes tem campos de largura fixa.
    pub(crate) fn offset(&self) -> usize {
        self.offset
    }

    /// A estrutura do pedido com as folhas ecoadas e os blocos de `blank` vazios; `None` quando ela não fecha.
    pub(crate) fn neutral(&self, request: &[u8], blank: &[String]) -> Option<Vec<u8>> {
        self.neutral_parsed(&self.parse(request)?, blank)
    }

    /// A árvore do pedido, lida uma vez para várias chaves com blocos vazios diferentes.
    pub(crate) fn parse(&self, request: &[u8]) -> Option<ParsedRequest> {
        Some(ParsedRequest(
            parse(request.get(self.offset..)?, self.shape, &self.constructed).ok()?,
        ))
    }

    /// [`RequestKey::neutral`] sobre a árvore já lida.
    pub(crate) fn neutral_parsed(&self, parsed: &ParsedRequest, blank: &[String]) -> Option<Vec<u8>> {
        let mut blocks = parsed.0.clone();
        empty_blocks(&mut blocks, "", blank);
        let mut out = Vec::new();
        encode(self.shape, &blocks, "", &mut out, &mut |path, _| {
            Ok(self
                .echoed
                .iter()
                .any(|pattern| path_matches(pattern, path))
                .then(Vec::new))
        })
        .ok()?;
        Some(out)
    }
}

/// Esvazia os blocos construídos cujo caminho está em `paths`.
fn empty_blocks(blocks: &mut [Block], parent: &str, paths: &[String]) {
    for block in blocks {
        let path = format!("{parent}/{}", hex(&block.tag));
        if let Body::Constructed(children) = &mut block.body {
            if paths.contains(&path) {
                block.body = Body::Leaf(Vec::new());
            } else {
                empty_blocks(children, &path, paths);
            }
        }
    }
}

#[derive(Default)]
struct Requested {
    nodes: BTreeMap<String, Vec<u8>>,
    fields: BTreeMap<usize, Vec<u8>>,
}

impl Requested {
    /// O valor do pedido no caminho de um eco, que pode ter passos `*`.
    fn node(&self, pattern: &str) -> Option<&Vec<u8>> {
        self.nodes
            .iter()
            .find_map(|(path, value)| path_matches(pattern, path).then_some(value))
    }
}

fn replacement(
    dynamic: &Dynamic,
    recorded_width: usize,
    asked: &Requested,
    emitted: u64,
) -> Result<Vec<u8>, RuleError> {
    match dynamic {
        Dynamic::EchoNode(pattern) => asked.node(pattern).cloned().ok_or(RuleError),
        Dynamic::EchoField(index) => asked.fields.get(index).cloned().ok_or(RuleError),
        Dynamic::Counter { start } => {
            let value = start.wrapping_add(emitted);
            let bytes = value.to_be_bytes();
            Ok(bytes[bytes.len() - recorded_width.min(8)..].to_vec())
        }
    }
}

fn be_value(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte))
}

/// O primeiro valor de cada caminho de folha, em ordem do documento.
fn collect_first(blocks: &[Block], parent: &str, found: &mut BTreeMap<String, Vec<u8>>) {
    for block in blocks {
        let path = format!("{parent}/{}", hex(&block.tag));
        match &block.body {
            Body::Leaf(value) => {
                found.entry(path).or_insert_with(|| value.clone());
            }
            Body::Constructed(children) => collect_first(children, &path, found),
        }
    }
}

fn encode_length(form: LengthForm, size: usize) -> Result<Vec<u8>, RuleError> {
    match form {
        LengthForm::ShortLong => {
            if size < 0x80 {
                return Ok(vec![u8::try_from(size).map_err(|_| RuleError)?]);
            }
            let bytes = size.to_be_bytes();
            let skip = bytes.iter().take_while(|byte| **byte == 0).count();
            let significant = &bytes[skip..];
            if significant.len() > 4 {
                return Err(RuleError);
            }
            let mut out = vec![0x80 + u8::try_from(significant.len()).map_err(|_| RuleError)?];
            out.extend_from_slice(significant);
            Ok(out)
        }
        LengthForm::Fixed { width, endianness } => {
            let bytes = u64::try_from(size).map_err(|_| RuleError)?.to_be_bytes();
            if width > 8 || bytes[..8 - width].iter().any(|byte| *byte != 0) {
                return Err(RuleError);
            }
            let mut out = bytes[8 - width..].to_vec();
            if endianness == Some(Endianness::Little) {
                out.reverse();
            }
            Ok(out)
        }
    }
}

fn read_tag(bytes: &[u8], at: usize, form: TagForm) -> Option<usize> {
    match form {
        TagForm::Fixed { width, .. } => (at + width <= bytes.len()).then_some(width),
        TagForm::Base128 => base128_tag_width(bytes.get(at..)?),
    }
}

/// O comprimento em `bytes[at..]`: (bytes que ele ocupa, tamanho do valor).
fn read_length(bytes: &[u8], at: usize, form: LengthForm) -> Option<(usize, usize)> {
    let big = |field: &[u8]| {
        field.iter().try_fold(0usize, |acc, byte| {
            acc.checked_mul(256)?.checked_add(usize::from(*byte))
        })
    };
    match form {
        LengthForm::ShortLong => {
            let first = *bytes.get(at)?;
            if first < 0x80 {
                return Some((1, usize::from(first)));
            }
            let count = usize::from(first - 0x80);
            if count == 0 || count > 4 {
                return None;
            }
            Some((1 + count, big(bytes.get(at + 1..at + 1 + count)?)?))
        }
        LengthForm::Fixed { width, endianness } => {
            let field = bytes.get(at..at + width)?;
            if endianness == Some(Endianness::Little) {
                let reversed: Vec<u8> = field.iter().rev().copied().collect();
                Some((width, big(&reversed)?))
            } else {
                Some((width, big(field)?))
            }
        }
    }
}

fn parse(region: &[u8], shape: Shape, constructed: &HashSet<String>) -> Result<Vec<Block>, RuleError> {
    let mut budget = MAX_BLOCKS;
    parse_level(region, shape, constructed, "", 1, &mut budget).ok_or(RuleError)
}

fn parse_level(
    bytes: &[u8],
    shape: Shape,
    constructed: &HashSet<String>,
    parent: &str,
    depth: usize,
    budget: &mut usize,
) -> Option<Vec<Block>> {
    let mut blocks = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        *budget = budget.checked_sub(1)?;
        let tag_width = read_tag(bytes, at, shape.tag)?;
        let (length_width, size) = read_length(bytes, at + tag_width, shape.length)?;
        let start = at + tag_width + length_width;
        let end = start.checked_add(size)?;
        let value = bytes.get(start..end)?;
        let tag = bytes[at..at + tag_width].to_vec();
        let path = format!("{parent}/{}", hex(&tag));
        let body = if constructed.contains(&path) {
            if depth >= MAX_DEPTH {
                return None;
            }
            // Um valor que a inferência tomou por construído (um identificador que fecha como TLV em parte das
            // amostras) segue como folha quando não fecha, em vez de reprovar a mensagem toda.
            match parse_level(value, shape, constructed, &path, depth + 1, budget) {
                Some(children) => Body::Constructed(children),
                None if *budget > 0 => Body::Leaf(value.to_vec()),
                None => return None,
            }
        } else {
            Body::Leaf(value.to_vec())
        };
        blocks.push(Block {
            tag,
            length_bytes: bytes[at + tag_width..start].to_vec(),
            recorded_size: size,
            body,
        });
        at = end;
    }
    Some(blocks)
}

#[cfg(test)]
mod tests {
    use camazotz_spec::{Confidence, Direction, Field, MessageRole, SemanticClass};

    use super::*;

    const SHAPE: Shape = Shape {
        tag: TagForm::Fixed {
            width: 1,
            endianness: None,
        },
        length: LengthForm::ShortLong,
    };

    #[test]
    fn given_a_five_or_six_byte_tag_when_reading_base_128_then_only_five_bytes_are_accepted() {
        let five = [0x81, 0x81, 0x81, 0x81, 0x01, 0x00];
        let six = [0x81, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00];
        assert_eq!(read_tag(&five, 0, TagForm::Base128), Some(5));
        assert_eq!(read_tag(&six, 0, TagForm::Base128), None);
    }

    fn field(name: &str, offset: usize, width: usize) -> Field {
        Field {
            name: name.to_owned(),
            offset,
            width,
            endianness: Endianness::Big,
            semantics: SemanticClass::Unknown,
            confidence: Confidence::new(0.9).unwrap(),
            evidence: Vec::new(),
            rule: None,
            delimiter: None,
            width_from: None,
        }
    }

    fn message(id: &str, role: MessageRole, responds_to: Option<&str>) -> MessageType {
        MessageType {
            id: id.to_owned(),
            opcode: None,
            type_key: None,
            direction: Direction::DeviceToClient,
            role,
            responds_to: responds_to.map(str::to_owned),
            responds_to_also: Vec::new(),
            answered_opcodes: Vec::new(),
            fidelity: None,
            initiative: None,
            segmentation: None,
            fields: vec![field("head", 0, 1), field("body", 1, 0)],
        }
    }

    fn node(path: &str, constructed: bool, class: Option<NodeClass>) -> StructureNode {
        StructureNode {
            path: path.to_owned(),
            constructed,
            occurs: None,
            class,
            length_range: None,
            confidence: None,
            evidence: Vec::new(),
        }
    }

    fn structure(id: &str, nodes: Vec<StructureNode>) -> Structure {
        Structure {
            message: id.to_owned(),
            field: 1,
            shape: StructureShape::Tlv {
                tag: SHAPE.tag,
                length: SHAPE.length,
                max_depth: 2,
                nodes,
            },
        }
    }

    fn plan() -> TlvPlan {
        let request = message("req", MessageRole::Request, None);
        let response = message("resp", MessageRole::Response, Some("req"));
        let asked = structure("req", vec![node("/30", true, None), node("/30/02", false, None)]);
        let answered = structure(
            "resp",
            vec![
                node("/30", true, None),
                node(
                    "/30/02",
                    false,
                    Some(NodeClass::Echo {
                        request_path: Some("/30/02".to_owned()),
                        request_field: None,
                    }),
                ),
                node("/30/04", false, Some(NodeClass::Unknown)),
            ],
        );
        TlvPlan::build(&answered, &response, &[], &[(&request, &asked)]).unwrap()
    }

    fn wire(id: &[u8], text: &[u8]) -> Vec<u8> {
        let mut inner = vec![0x02, u8::try_from(id.len()).unwrap()];
        inner.extend_from_slice(id);
        inner.extend_from_slice(&[0x04, u8::try_from(text.len()).unwrap()]);
        inner.extend_from_slice(text);
        let mut out = vec![0x01, 0x30, u8::try_from(inner.len()).unwrap()];
        out.extend_from_slice(&inner);
        out
    }

    fn request(id: &[u8]) -> Vec<u8> {
        let mut inner = vec![0x02];
        inner.extend_from_slice(&encode_length(SHAPE.length, id.len()).unwrap());
        inner.extend_from_slice(id);
        let mut out = vec![0x01, 0x30];
        out.extend_from_slice(&encode_length(SHAPE.length, inner.len()).unwrap());
        out.extend_from_slice(&inner);
        out
    }

    #[test]
    fn given_the_same_id_when_applying_then_the_recorded_bytes_come_back() {
        let recorded = wire(&[7], b"abc");
        let patched = plan().apply(&recorded, Some(&request(&[7])), None, 0).unwrap();
        assert_eq!(patched.bytes, recorded);
        assert_eq!(patched.delta, 0);
    }

    #[test]
    fn given_an_id_that_grows_when_applying_then_the_enclosing_length_follows() {
        let recorded = wire(&[7], b"abc");
        let patched = plan().apply(&recorded, Some(&request(&[1, 2, 3])), None, 0).unwrap();
        assert_eq!(patched.bytes, wire(&[1, 2, 3], b"abc"));
        assert_eq!(patched.delta, 2);
        assert_eq!(patched.boundary, recorded.len());
    }

    #[test]
    fn given_an_id_that_crosses_127_when_applying_then_the_length_goes_to_the_long_form_and_back() {
        let long = vec![9u8; 130];
        let recorded = wire(&[7], b"abc");
        let grown = plan().apply(&recorded, Some(&request(&long)), None, 0).unwrap();
        // O bloco interno passa de 127 bytes e ganha a forma longa 0x81.
        assert_eq!(grown.bytes[1..4], [0x30, 0x81, 0x8a]);
        let back = plan().apply(&grown.bytes, Some(&request(&[7])), None, 0).unwrap();
        assert_eq!(back.bytes, recorded);
    }

    #[test]
    fn given_no_request_when_the_leaf_echoes_then_the_plan_fails() {
        assert_eq!(plan().apply(&wire(&[7], b"abc"), None, None, 0).unwrap_err(), RuleError);
    }

    #[test]
    fn given_a_fixed_length_that_does_not_fit_when_encoding_then_it_fails() {
        let form = LengthForm::Fixed {
            width: 1,
            endianness: None,
        };
        assert_eq!(encode_length(form, 255).unwrap(), vec![0xff]);
        assert_eq!(encode_length(form, 256), Err(RuleError));
        assert_eq!(
            encode_length(LengthForm::ShortLong, 300).unwrap(),
            vec![0x82, 0x01, 0x2c]
        );
    }

    #[test]
    fn given_a_counter_leaf_when_applying_then_it_advances_by_the_emitted_count() {
        let response = message("resp", MessageRole::Response, None);
        let counted = structure(
            "resp",
            vec![node("/30", true, None), node("/30/02", false, Some(NodeClass::Counter))],
        );
        let recorded = vec![0x01, 0x30, 0x03, 0x02, 0x01, 0x05];
        let plan = TlvPlan::build(&counted, &response, &[&recorded], &[]).unwrap();
        let patched = plan.apply(&recorded, None, None, 3).unwrap();
        assert_eq!(patched.bytes, vec![0x01, 0x30, 0x03, 0x02, 0x01, 0x08]);
    }

    #[test]
    fn given_a_repeated_parent_when_applying_then_only_the_first_occurrence_is_replaced() {
        let recorded = [0x01, 0x30, 0x03, 0x02, 0x01, 0x07, 0x30, 0x03, 0x02, 0x01, 0x08];
        let patched = plan().apply(&recorded, Some(&request(&[9])), None, 0).unwrap();
        assert_eq!(
            patched.bytes,
            [0x01, 0x30, 0x03, 0x02, 0x01, 0x09, 0x30, 0x03, 0x02, 0x01, 0x08]
        );
    }

    #[test]
    fn given_ids_of_other_widths_when_masking_then_the_responses_compare_equal() {
        let plan = plan();
        assert_eq!(plan.masked(&wire(&[7], b"abc")), plan.masked(&wire(&[1, 2, 3], b"abc")));
        assert_ne!(plan.masked(&wire(&[7], b"abc")), plan.masked(&wire(&[7], b"abd")));
    }

    /// Pedidos `a0` e `a1` respondidos pelo mesmo tipo `a2`, com o eco por `/30/*/02`.
    fn shared_plan() -> TlvPlan {
        let get = message("get", MessageRole::Request, None);
        let set = message("set", MessageRole::Request, None);
        let response = message("resp", MessageRole::Response, Some("get"));
        let asked = |id: &str, operation: &str| {
            structure(
                id,
                vec![
                    node("/30", true, None),
                    node(&format!("/30/{operation}"), true, None),
                    node(&format!("/30/{operation}/02"), false, None),
                ],
            )
        };
        let answered = structure(
            "resp",
            vec![
                node("/30", true, None),
                node("/30/a2", true, None),
                node(
                    "/30/a2/02",
                    false,
                    Some(NodeClass::Echo {
                        request_path: Some("/30/*/02".to_owned()),
                        request_field: None,
                    }),
                ),
            ],
        );
        let (asked_get, asked_set) = (asked("get", "a0"), asked("set", "a1"));
        TlvPlan::build(&answered, &response, &[], &[(&get, &asked_get), (&set, &asked_set)]).unwrap()
    }

    fn operation(tag: u8, id: u8) -> Vec<u8> {
        vec![0x01, 0x30, 0x05, tag, 0x03, 0x02, 0x01, id]
    }

    #[test]
    fn given_a_shared_response_when_applying_then_the_id_of_either_request_type_is_copied() {
        for tag in [0xa0, 0xa1] {
            let patched = shared_plan()
                .apply(&operation(0xa2, 7), Some(&operation(tag, 9)), None, 0)
                .unwrap();
            assert_eq!(patched.bytes, operation(0xa2, 9));
        }
    }

    #[test]
    fn given_a_response_that_copied_a_request_block_when_applying_then_it_copies_the_current_one() {
        let ids = |operation: u8, id: u8, values: &[u8]| {
            let mut inner = vec![0x02, 0x01, id, 0x30, u8::try_from(values.len()).unwrap()];
            inner.extend_from_slice(values);
            let mut body = vec![operation, u8::try_from(inner.len()).unwrap()];
            body.extend_from_slice(&inner);
            let mut out = vec![0x01, 0x30, u8::try_from(body.len()).unwrap()];
            out.extend_from_slice(&body);
            out
        };
        let nodes = |operation: &str| {
            vec![
                node("/30", true, None),
                node(&format!("/30/{operation}"), true, None),
                node(&format!("/30/{operation}/30"), true, None),
            ]
        };
        let mut answered = nodes("a2");
        answered.push(node(
            "/30/a2/02",
            false,
            Some(NodeClass::Echo {
                request_path: Some("/30/a3/02".to_owned()),
                request_field: None,
            }),
        ));
        let set = message("set", MessageRole::Request, None);
        let response = message("resp", MessageRole::Response, Some("set"));
        let plan = TlvPlan::build(
            &structure("resp", answered),
            &response,
            &[],
            &[(&set, &structure("set", nodes("a3")))],
        )
        .unwrap();
        let (before, recorded) = (ids(0xa3, 7, &[0x04, 0x01, b'a']), ids(0xa2, 7, &[0x04, 0x01, b'a']));
        let now = ids(0xa3, 9, &[0x04, 0x02, b'b', b'c']);
        let patched = plan.apply(&recorded, Some(&now), Some(&before), 0).unwrap();
        assert_eq!(patched.bytes, ids(0xa2, 9, &[0x04, 0x02, b'b', b'c']));
        assert_eq!(plan.copied_blocks(&before, &recorded), vec!["/30/a3/30".to_owned()]);
        // Resposta com outro conteúdo não é cópia: fica o gravado.
        let other = ids(0xa2, 7, &[0x04, 0x01, b'z']);
        let patched = plan.apply(&other, Some(&now), Some(&before), 0).unwrap();
        assert_eq!(patched.bytes, ids(0xa2, 9, &[0x04, 0x01, b'z']));
    }

    #[test]
    fn given_a_constructed_value_that_does_not_close_when_parsing_then_it_stays_a_leaf() {
        let constructed = HashSet::from(["/30".to_owned(), "/30/06".to_owned()]);
        let blocks = parse(&[0x30, 0x04, 0x06, 0x02, 0x2b, 0x7f], SHAPE, &constructed).unwrap();
        let Body::Constructed(children) = &blocks[0].body else {
            panic!("constructed");
        };
        assert!(matches!(&children[0].body, Body::Leaf(value) if value == &[0x2b, 0x7f]));
    }

    #[test]
    fn given_an_optional_echo_leaf_absent_from_the_response_when_checking_the_echo_then_the_id_decides() {
        let echo = |path: &str| {
            node(
                path,
                false,
                Some(NodeClass::Echo {
                    request_path: Some(path.to_owned()),
                    request_field: None,
                }),
            )
        };
        let asked = structure("req", vec![node("/30", true, None), node("/30/02", false, None)]);
        let answered = structure("resp", vec![node("/30", true, None), echo("/30/02"), echo("/30/04")]);
        let request = message("req", MessageRole::Request, None);
        let response = message("resp", MessageRole::Response, Some("req"));
        let plan = TlvPlan::build(&answered, &response, &[], &[(&request, &asked)]).unwrap();
        let id_only = |id: u8| [0x01, 0x30, 0x03, 0x02, 0x01, id];
        assert_eq!(plan.echoes_request(&id_only(7), &id_only(7)), Some(true));
        assert_eq!(plan.echoes_request(&id_only(8), &id_only(7)), Some(false));
        assert_eq!(plan.echoes_request(&id_only(7), &[0x01, 0x30, 0x00]), Some(false));
    }

    #[test]
    fn given_a_recorded_pair_when_checking_the_echo_then_only_the_matching_id_is_accepted() {
        let plan = shared_plan();
        assert_eq!(
            plan.echoes_request(&operation(0xa1, 7), &operation(0xa2, 7)),
            Some(true)
        );
        assert_eq!(
            plan.echoes_request(&operation(0xa1, 8), &operation(0xa2, 7)),
            Some(false)
        );
        assert_eq!(plan.echoes_request(&operation(0xa1, 7), &[0x01, 0x30, 0x7f]), None);
    }
}
