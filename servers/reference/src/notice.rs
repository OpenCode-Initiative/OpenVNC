//! Avisos do servidor para o operador remoto e para a bandeja (por
//! exemplo: Ctrl+Alt+Del recusado pelo Windows).
//!
//! [`publish`] registra no log, manda para as sessoes nativas que
//! anunciaram a capability `NOTICE` e guarda o ultimo aviso com um numero
//! crescente, que a bandeja le pelo pipe e mostra uma vez.

use std::sync::{Mutex, OnceLock};

use tokio::sync::broadcast;

/// Tamanho maximo do texto (o resto e cortado).
const MAX_TEXT: usize = 300;

struct Hub {
    tx: broadcast::Sender<String>,
    /// Ultimo aviso: (numero, texto). Numero 0 = nenhum.
    last: Mutex<(u64, String)>,
}

fn hub() -> &'static Hub {
    static H: OnceLock<Hub> = OnceLock::new();
    H.get_or_init(|| Hub {
        tx: broadcast::channel(16).0,
        last: Mutex::new((0, String::new())),
    })
}

/// Corta em `MAX_TEXT` bytes sem quebrar caractere.
fn clip(text: &str) -> String {
    if text.len() <= MAX_TEXT {
        return text.to_owned();
    }
    let mut end = MAX_TEXT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Publica um aviso (nunca coloque senhas ou tokens no texto).
pub fn publish(text: &str) {
    let text = clip(text);
    tracing::warn!("aviso ao operador: {text}");
    let h = hub();
    {
        let mut l = h.last.lock().unwrap_or_else(|e| e.into_inner());
        l.0 += 1;
        l.1 = text.clone();
    }
    // sem sessoes ouvindo: so log e bandeja
    let _ = h.tx.send(text);
}

/// Recebe os avisos publicados daqui em diante.
pub fn subscribe() -> broadcast::Receiver<String> {
    hub().tx.subscribe()
}

/// Ultimo aviso (numero, texto); numero 0 = nenhum ainda.
pub fn last() -> (u64, String) {
    hub().last.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aviso_chega_aos_inscritos_e_fica_como_ultimo() {
        let mut rx = subscribe();
        let (n0, _) = last();
        publish("Ctrl+Alt+Del nao enviado: teste");
        assert_eq!(rx.try_recv().unwrap(), "Ctrl+Alt+Del nao enviado: teste");
        let (n1, t) = last();
        assert!(n1 > n0);
        assert_eq!(t, "Ctrl+Alt+Del nao enviado: teste");
    }

    #[test]
    fn texto_longo_e_cortado_sem_quebrar_caractere() {
        let s = "\u{e7}".repeat(400);
        let c = clip(&s);
        assert!(c.len() <= MAX_TEXT);
        assert!(c.chars().all(|ch| ch == '\u{e7}'));
    }
}
