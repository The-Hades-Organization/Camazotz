//! Visualização e revisão de uma especificação inferida sobre uma captura: casamento das mensagens com os tipos,
//! decodificação dos campos, vista hexadecimal por classe, estado puro da revisão e a interface de terminal.

mod decode;
mod hexview;
mod matching;
mod state;
mod tui;

pub use decode::decode_field;
pub use hexview::{
    FieldView, class_letter, field_views, node_classes, render_message, render_message_in, render_plain,
};
pub use matching::{Captured, classify, matches};
pub use state::{Key, Mode, Outcome, ReviewState, parse_class};
pub use tui::{draw, run_review, run_view};
