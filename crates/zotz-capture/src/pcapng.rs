//! Leitor de blocos do `pcapng`: Section Header, Interface Description, Enhanced Packet e Simple Packet.
//! Os demais blocos (nomes, estatísticas, comentários) são pulados.

use crate::pcap::{ByteOrder, CaptureError, LinkType, Packet, Timestamp};

const BLOCK_INTERFACE: u32 = 0x0000_0001;
const BLOCK_SIMPLE_PACKET: u32 = 0x0000_0003;
const BLOCK_ENHANCED_PACKET: u32 = 0x0000_0006;

/// Número mágico de ordem de bytes do Section Header, lido na ordem da seção.
const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
const SUPPORTED_MAJOR_VERSION: u16 = 1;

/// Tipo, tamanho total e tamanho repetido ao final: todo bloco tem ao menos isso.
const BLOCK_OVERHEAD: usize = 12;
const OPTION_END: u16 = 0;
const OPTION_IF_TSRESOL: u16 = 9;
/// Resolução padrão do `pcapng` quando a interface não declara `if_tsresol`: microssegundos.
const DEFAULT_TICKS_PER_SECOND: u128 = 1_000_000;
const TSRESOL_BASE2_FLAG: u8 = 0x80;
/// Maior expoente que mantém `ticks * 10^9` dentro de u128 sem estouro.
const MAX_TSRESOL_EXPONENT: u32 = 18;

#[derive(Debug, Clone, Copy)]
struct Interface {
    link_type: LinkType,
    ticks_per_second: u128,
}

pub(crate) struct NgPackets<'a> {
    bytes: &'a [u8],
    offset: usize,
    order: ByteOrder,
    /// Interfaces da seção atual, na ordem em que foram declaradas.
    interfaces: Vec<Interface>,
    failed: bool,
}

impl<'a> NgPackets<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Result<Self, CaptureError> {
        let mut reader = Self {
            bytes,
            offset: 0,
            order: ByteOrder::Little,
            interfaces: Vec::new(),
            failed: false,
        };
        // O primeiro bloco precisa ser um Section Header válido.
        reader.read_section_header()?;
        reader.offset = 0;
        reader.interfaces.clear();
        Ok(reader)
    }

    /// Lê o Section Header em `self.offset` e devolve o tamanho do bloco. Atualiza a ordem de bytes da seção.
    fn read_section_header(&mut self) -> Result<usize, CaptureError> {
        let start = self.offset;
        let minimum = BLOCK_OVERHEAD + 16;
        let Some(head) = self.bytes.get(start..start + 12) else {
            return Err(CaptureError::TooShort);
        };
        // O tamanho do bloco depende da ordem, que só o número mágico revela.
        let order = match (
            u32::from_le_bytes([head[8], head[9], head[10], head[11]]),
            u32::from_be_bytes([head[8], head[9], head[10], head[11]]),
        ) {
            (BYTE_ORDER_MAGIC, _) => ByteOrder::Little,
            (_, BYTE_ORDER_MAGIC) => ByteOrder::Big,
            _ => {
                return Err(CaptureError::InvalidRecord {
                    offset: start,
                    reason: "bad byte-order magic",
                });
            }
        };
        let length = order.u32(&head[4..8]) as usize;
        self.order = order;
        let block = self.block_body(start, length, minimum)?;
        if order.u16(&block[4..6]) != SUPPORTED_MAJOR_VERSION {
            return Err(CaptureError::InvalidRecord {
                offset: start,
                reason: "unsupported pcapng major version",
            });
        }
        Ok(length)
    }

    /// Confere o tamanho de um bloco e devolve o miolo (entre o cabeçalho de 8 bytes e o tamanho repetido).
    fn block_body(&self, start: usize, length: usize, minimum: usize) -> Result<&'a [u8], CaptureError> {
        let end = start.checked_add(length).filter(|end| *end <= self.bytes.len());
        let Some(end) = end else {
            return Err(CaptureError::TruncatedRecord { offset: start });
        };
        if length < minimum.max(BLOCK_OVERHEAD) || length & 0b11 != 0 {
            return Err(CaptureError::InvalidRecord {
                offset: start,
                reason: "invalid block length",
            });
        }
        let trailer = self.order.u32(&self.bytes[end - 4..end]) as usize;
        if trailer != length {
            return Err(CaptureError::InvalidRecord {
                offset: start,
                reason: "block length mismatch",
            });
        }
        Ok(&self.bytes[start + 8..end - 4])
    }

    fn parse_interface(&self, start: usize, body: &[u8]) -> Result<Interface, CaptureError> {
        // Corpo: linktype u16, reservado u16, snaplen u32, opções.
        if body.len() < 8 {
            return Err(CaptureError::InvalidRecord {
                offset: start,
                reason: "interface block too short",
            });
        }
        let link_type = LinkType::from_code(u32::from(self.order.u16(&body[0..2])));
        let ticks_per_second = self.read_resolution(start, &body[8..])?;
        Ok(Interface {
            link_type,
            ticks_per_second,
        })
    }

    fn read_resolution(&self, start: usize, mut options: &[u8]) -> Result<u128, CaptureError> {
        let mut resolution = DEFAULT_TICKS_PER_SECOND;
        while options.len() >= 4 {
            let code = self.order.u16(&options[0..2]);
            let length = self.order.u16(&options[2..4]) as usize;
            if code == OPTION_END {
                break;
            }
            let padded = length.div_ceil(4) * 4;
            let Some(value) = options.get(4..4 + length) else {
                return Err(CaptureError::InvalidRecord {
                    offset: start,
                    reason: "option runs past the block",
                });
            };
            if code == OPTION_IF_TSRESOL && length == 1 {
                resolution = tsresol_ticks(value[0]).ok_or(CaptureError::InvalidRecord {
                    offset: start,
                    reason: "unsupported if_tsresol",
                })?;
            }
            options = options.get(4 + padded..).unwrap_or(&[]);
        }
        Ok(resolution)
    }

    fn parse_enhanced(&self, start: usize, body: &'a [u8]) -> Result<Packet<'a>, CaptureError> {
        // Corpo: interface u32, ts alto u32, ts baixo u32, capturado u32, original u32, dados.
        if body.len() < 20 {
            return Err(CaptureError::InvalidRecord {
                offset: start,
                reason: "packet block too short",
            });
        }
        let interface =
            self.interfaces
                .get(self.order.u32(&body[0..4]) as usize)
                .ok_or(CaptureError::InvalidRecord {
                    offset: start,
                    reason: "packet refers to an unknown interface",
                })?;
        let ticks = (u64::from(self.order.u32(&body[4..8])) << 32) | u64::from(self.order.u32(&body[8..12]));
        let captured = self.order.u32(&body[12..16]) as usize;
        let original_len = self.order.u32(&body[16..20]);
        let data = body.get(20..20 + captured).ok_or(CaptureError::InvalidRecord {
            offset: start,
            reason: "captured length exceeds the block",
        })?;
        Ok(Packet {
            timestamp: Timestamp::from_ticks(ticks, interface.ticks_per_second),
            link_type: interface.link_type,
            data,
            original_len,
        })
    }

    fn parse_simple(&self, start: usize, body: &'a [u8]) -> Result<Packet<'a>, CaptureError> {
        // Corpo: tamanho original u32, dados. Não há instante nem interface: vale a primeira.
        let interface = self.interfaces.first().ok_or(CaptureError::InvalidRecord {
            offset: start,
            reason: "packet before any interface",
        })?;
        let Some(original) = body.get(0..4) else {
            return Err(CaptureError::InvalidRecord {
                offset: start,
                reason: "simple packet block too short",
            });
        };
        let original_len = self.order.u32(original);
        let available = body.len() - 4;
        let captured = (original_len as usize).min(available);
        Ok(Packet {
            timestamp: Timestamp::default(),
            link_type: interface.link_type,
            data: &body[4..4 + captured],
            original_len,
        })
    }

    fn read_block(&mut self) -> Result<Option<Packet<'a>>, CaptureError> {
        loop {
            let start = self.offset;
            if start == self.bytes.len() {
                return Ok(None);
            }
            let Some(head) = self.bytes.get(start..start + 8) else {
                return Err(CaptureError::TruncatedRecord { offset: start });
            };
            // O tipo do Section Header é igual nas duas ordens; os outros usam a ordem da seção vigente.
            if head[..4] == crate::pcap::PCAPNG_MAGIC {
                let length = self.read_section_header()?;
                self.interfaces.clear();
                self.offset = start + length;
                continue;
            }
            let block_type = self.order.u32(&head[0..4]);
            let length = self.order.u32(&head[4..8]) as usize;
            let body = self.block_body(start, length, BLOCK_OVERHEAD)?;
            self.offset = start + length;
            match block_type {
                BLOCK_INTERFACE => {
                    let interface = self.parse_interface(start, body)?;
                    self.interfaces.push(interface);
                }
                BLOCK_ENHANCED_PACKET => return self.parse_enhanced(start, body).map(Some),
                BLOCK_SIMPLE_PACKET => return self.parse_simple(start, body).map(Some),
                // Blocos de nomes, estatísticas, pacotes obsoletos e extensões não carregam tráfego que usamos.
                _ => {}
            }
        }
    }
}

/// Converte o byte `if_tsresol` em ticks por segundo: base 10 (`10^n`) ou base 2 (`2^n`, bit alto ligado).
fn tsresol_ticks(raw: u8) -> Option<u128> {
    let exponent = u32::from(raw & !TSRESOL_BASE2_FLAG);
    if raw & TSRESOL_BASE2_FLAG != 0 {
        // 2^n com n até 63 mantém o produto por 10^9 dentro de u128.
        (exponent <= 63).then(|| 1u128 << exponent)
    } else {
        (exponent <= MAX_TSRESOL_EXPONENT).then(|| 10u128.pow(exponent))
    }
}

impl<'a> Iterator for NgPackets<'a> {
    type Item = Result<Packet<'a>, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        match self.read_block() {
            Ok(Some(packet)) => Some(Ok(packet)),
            Ok(None) => None,
            Err(err) => {
                self.failed = true;
                Some(Err(err))
            }
        }
    }
}
