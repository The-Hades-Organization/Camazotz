//! Interface de terminal (ratatui) sobre o `ReviewState`: a mensagem em hexadecimal à esquerda por classe, a tabela de
//! campos abaixo, a linha de estado e a de ajuda.

use std::io;

use ratatui::DefaultTerminal;
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::hexview::{class_color, class_letter, field_views, legend, node_classes};
use crate::state::{Key, Mode, Outcome, ReviewState};

const ROW: usize = 16;

fn color_of(class: &str) -> Color {
    match class_color(class) {
        Some(32) => Color::Green,
        Some(33) => Color::Yellow,
        Some(34) => Color::Blue,
        Some(35) => Color::Magenta,
        Some(36) => Color::Cyan,
        _ => Color::Gray,
    }
}

/// Desenha o estado inteiro num quadro.
pub fn draw(frame: &mut Frame, state: &ReviewState) {
    let [head, hex, table, status, help] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(4),
        Constraint::Length(8),
        Constraint::Length(1),
        Constraint::Length(2),
    ])
    .areas(frame.area());

    let message = state.messages.get(state.message);
    let ty = state.current_type();
    let title = format!(
        "message {}/{}  {}  {}",
        state.message + 1,
        state.messages.len(),
        message.map_or_else(String::new, |m| format!("{:?}, {} bytes", m.direction, m.bytes.len())),
        ty.map_or("(no type matched)", |ty| ty.id.as_str())
    );
    frame.render_widget(
        Paragraph::new(title).style(Style::new().add_modifier(Modifier::BOLD)),
        head,
    );

    let bytes = message.map_or(&[][..], |m| m.bytes.as_slice());
    let views = ty.map(|ty| field_views(ty, bytes)).unwrap_or_default();
    let overlay = ty
        .map(|ty| node_classes(&state.spec.structures, ty, bytes))
        .unwrap_or_default();
    let mut owner = vec![None; bytes.len()];
    for view in &views {
        for slot in owner.iter_mut().take(view.end).skip(view.start) {
            *slot = Some(view.index);
        }
    }
    let mut lines = Vec::new();
    for (row, chunk) in bytes.chunks(ROW).enumerate() {
        let mut spans = vec![Span::raw(format!("{:04x}  ", row * ROW))];
        for (column, byte) in chunk.iter().enumerate() {
            let field = owner[row * ROW + column];
            let class = overlay
                .get(row * ROW + column)
                .copied()
                .flatten()
                .or(field.map(|index| views[index].class));
            let mut style = class.map(|class| Style::new().fg(color_of(class))).unwrap_or_default();
            if field.is_some() && field == Some(state.field) {
                style = style.add_modifier(Modifier::REVERSED);
            }
            spans.push(Span::styled(format!("{byte:02x}"), style));
            spans.push(Span::raw(" "));
        }
        lines.push(Line::from(spans));
    }
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title("bytes")),
        hex,
    );

    let rows: Vec<Line> = views
        .iter()
        .map(|view| {
            let mark = if view.index == state.field { '>' } else { ' ' };
            Line::styled(
                format!(
                    "{mark} {} {:<18} {:>4}..{:<4} {:<12} {}  ({:.2})",
                    class_letter(view.class),
                    view.name,
                    view.start,
                    view.end,
                    view.class,
                    view.value,
                    view.confidence
                ),
                Style::new().fg(color_of(view.class)),
            )
        })
        .collect();
    frame.render_widget(
        Paragraph::new(rows).block(Block::default().borders(Borders::ALL).title("fields")),
        table,
    );

    let status_text = match &state.mode {
        Mode::Input { label, buffer } => format!("{label}: {buffer}_"),
        Mode::Browse if state.changed => format!("{} (unsaved changes: {})", state.status, state.spec.overrides.len()),
        Mode::Browse => state.status.clone(),
    };
    frame.render_widget(Paragraph::new(status_text), status);
    let keys = if state.editable {
        "j/k message  h/l field  r rename  c class  m merge  s split  w resize  u undo  q save and quit"
    } else {
        "j/k message  h/l field  q quit"
    };
    frame.render_widget(Paragraph::new(vec![Line::raw(keys), Line::raw(legend())]), help);
}

fn to_key(code: KeyCode) -> Option<Key> {
    Some(match code {
        KeyCode::Char(c) => Key::Char(c),
        KeyCode::Enter => Key::Enter,
        KeyCode::Esc => Key::Esc,
        KeyCode::Backspace => Key::Backspace,
        KeyCode::Up => Key::Up,
        KeyCode::Down => Key::Down,
        KeyCode::Left => Key::Left,
        KeyCode::Right => Key::Right,
        _ => return None,
    })
}

fn event_loop(terminal: &mut DefaultTerminal, state: &mut ReviewState) -> io::Result<()> {
    loop {
        terminal.draw(|frame| draw(frame, state))?;
        if let Event::Key(key) = event::read()? {
            if key.kind == KeyEventKind::Release {
                continue;
            }
            if let Some(key) = to_key(key.code)
                && state.handle_key(key) == Outcome::Quit
            {
                return Ok(());
            }
        }
    }
}

fn run(mut state: ReviewState) -> io::Result<ReviewState> {
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, &mut state);
    ratatui::restore();
    result.map(|()| state)
}

/// Vista somente leitura.
pub fn run_view(state: ReviewState) -> io::Result<()> {
    run(state).map(|_| ())
}

/// Revisão com edição; devolve o estado para o chamador salvar a especificação.
pub fn run_review(state: ReviewState) -> io::Result<ReviewState> {
    run(state)
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::state::tests_support::sample_state;

    fn screen(state: &ReviewState) -> String {
        let mut terminal = Terminal::new(TestBackend::new(100, 28)).expect("terminal");
        terminal.draw(|frame| draw(frame, state)).expect("draw");
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>()
    }

    #[test]
    fn the_screen_shows_the_type_the_bytes_and_the_field_table() {
        let text = screen(&sample_state(true));
        assert!(text.contains("message 1/3"), "{text}");
        assert!(text.contains("10 00 01 09"), "{text}");
        assert!(text.contains("head") && text.contains("constant"), "{text}");
        assert!(text.contains("r rename"), "{text}");
    }

    #[test]
    fn an_input_prompt_and_a_read_only_help_line_are_drawn() {
        let mut state = sample_state(true);
        state.handle_key(Key::Char('r'));
        state.handle_key(Key::Char('x'));
        assert!(screen(&state).contains("rename to: x_"));
        assert!(!screen(&sample_state(false)).contains("r rename"));
    }
}
