//! Keeps track of what a viewer is holding down, so that nothing stays pressed
//! on this computer when the connection drops in the middle of a game.

use std::collections::HashSet;
use std::sync::mpsc::Sender;

use openvnc_core::{KeyEvent, PointerEvent};

use crate::Input;

/// Forwards input and releases what is still held when dropped.
pub struct Held {
    tx: Option<Sender<Input>>,
    keys: HashSet<u32>,
    /// Last button mask and where it was sent (`None`: relative movement).
    buttons: (u8, Option<(u16, u16)>),
}

impl Held {
    /// `None` in view only mode: everything is discarded.
    pub fn new(tx: Option<Sender<Input>>) -> Self {
        Held {
            tx,
            keys: HashSet::new(),
            buttons: (0, None),
        }
    }

    /// Forwards one event.
    pub fn send(&mut self, input: Input) {
        match &input {
            Input::Key(k) if k.down => {
                self.keys.insert(k.keysym);
            }
            Input::Key(k) => {
                self.keys.remove(&k.keysym);
            }
            Input::Pointer(p) => self.buttons = (p.buttons, Some((p.x, p.y))),
            Input::Motion { buttons, .. } => self.buttons = (*buttons, None),
        }
        if let Some(tx) = &self.tx {
            let _ = tx.send(input);
        }
    }

    /// Releases every key and button still held.
    pub fn release(&mut self) {
        for keysym in std::mem::take(&mut self.keys) {
            self.send(Input::Key(KeyEvent {
                keysym,
                down: false,
            }));
        }
        let (buttons, at) = self.buttons;
        if buttons != 0 {
            self.send(match at {
                Some((x, y)) => Input::Pointer(PointerEvent { buttons: 0, x, y }),
                None => Input::Motion {
                    dx: 0,
                    dy: 0,
                    buttons: 0,
                },
            });
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn releases_only_what_is_still_held() {
        let (tx, rx) = std::sync::mpsc::channel();
        let key = |keysym, down| Input::Key(KeyEvent { keysym, down });
        {
            let mut held = Held::new(Some(tx));
            held.send(key(0x77, true));
            held.send(key(0x61, true));
            held.send(key(0x61, false));
            held.send(Input::Motion {
                dx: 1,
                dy: 1,
                buttons: 1,
            });
        }
        let after: Vec<Input> = rx.try_iter().skip(4).collect();
        assert_eq!(after.len(), 2);
        assert!(matches!(
            after[0],
            Input::Key(KeyEvent {
                keysym: 0x77,
                down: false
            })
        ));
        assert!(matches!(after[1], Input::Motion { buttons: 0, .. }));
    }
}
