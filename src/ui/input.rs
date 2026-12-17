//! What the terminal reports, besides keys: the mouse, and pasted text as one piece.

#[cfg(unix)]
pub use unix::{read, start, stop};
#[cfg(not(unix))]
pub use windows::{read, start, stop};

#[cfg(unix)]
mod unix {
    use std::io::{self, stdout};

    use ratatui::crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
    use ratatui::crossterm::execute;
    use ratatui::crossterm::style::Print;

    pub use ratatui::crossterm::event::read;

    /// Report clicks, dragging and the wheel. What crossterm offers also reports every
    /// movement.
    const MOUSE_ON: Print<&str> = Print("\x1b[?1000h\x1b[?1002h\x1b[?1006h");
    const MOUSE_OFF: Print<&str> = Print("\x1b[?1006l\x1b[?1002l\x1b[?1000l");

    pub fn start() -> io::Result<()> {
        execute!(stdout(), EnableBracketedPaste, MOUSE_ON)
    }

    pub fn stop() {
        let _ = execute!(stdout(), MOUSE_OFF, DisableBracketedPaste);
    }
}

/// Windows has a call of its own for the mouse, and pasted text arrives as keys.
#[cfg(not(unix))]
mod windows {
    use std::io::{self, stdout};

    use ratatui::crossterm::event::{
        self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyModifiers, MouseEventKind,
    };
    use ratatui::crossterm::execute;

    /// What holding AltGr looks like.
    const ALT_GR: KeyModifiers = KeyModifiers::CONTROL.union(KeyModifiers::ALT);

    pub fn start() -> io::Result<()> {
        execute!(stdout(), EnableMouseCapture)
    }

    pub fn stop() {
        let _ = execute!(stdout(), DisableMouseCapture);
    }

    pub fn read() -> io::Result<Event> {
        loop {
            match event::read()? {
                // Nothing depends on it, and each event draws the screen again
                Event::Mouse(mouse) if mouse.kind == MouseEventKind::Moved => {}
                // Some keyboards need it for letters as common as "["
                Event::Key(mut key)
                    if matches!(key.code, KeyCode::Char(_)) && key.modifiers.contains(ALT_GR) =>
                {
                    key.modifiers -= ALT_GR;
                    return Ok(Event::Key(key));
                }
                event => return Ok(event),
            }
        }
    }
}
