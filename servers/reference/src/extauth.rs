//! External authentication (`auth_command`): delegates user and password to
//! a company program (LDAP/Active Directory, RADIUS, PAM, SSO bridge).
//!
//! Program contract:
//! - receives the password on standard input (no trailing `\n`) and never
//!   on the command line, so it does not show up in the process list;
//! - receives `OPENVNC_USER` and `OPENVNC_PEER` in the environment;
//! - exits with code 0 to accept; any other code, a failure to start or
//!   exceeding the timeout refuses;
//! - standard output is ignored; standard error goes to the diagnostic log
//!   (never to the audit log).

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Accepted user name limit (avoids abuse of the child process environment).
const MAX_USER: usize = 256;

/// Runs `cmd` and returns `Ok(())` if it accepted, `Err(reason)` if not.
pub fn check(
    cmd: &[String],
    timeout: Duration,
    user: &str,
    peer: &str,
    secret: &[u8],
) -> Result<(), String> {
    let Some((prog, args)) = cmd.split_first() else {
        return Err("empty auth_command".into());
    };
    if user.is_empty() || user.len() > MAX_USER || user.chars().any(char::is_control) {
        return Err("invalid user".into());
    }
    let mut child = Command::new(prog)
        .args(args)
        .env("OPENVNC_USER", user)
        .env("OPENVNC_PEER", peer)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("auth_command did not start: {e}"))?;
    if let Some(mut si) = child.stdin.take() {
        // a write error (program exited early) ends up in the exit code
        let _ = si.write_all(secret);
    }
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                if let Some(mut e) = child.stderr.take() {
                    let mut s = String::new();
                    let _ = std::io::Read::read_to_string(&mut e, &mut s);
                    if !s.trim().is_empty() {
                        tracing::debug!(user, "auth_command: {}", s.trim());
                    }
                }
                return if st.success() {
                    Ok(())
                } else {
                    Err(format!("refused by auth_command ({st})"))
                };
            }
            Ok(None) if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("auth_command exceeded the timeout".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(format!("auth_command: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> Vec<String> {
        if cfg!(windows) {
            vec!["cmd".into(), "/C".into(), script.into()]
        } else {
            vec!["sh".into(), "-c".into(), script.into()]
        }
    }

    #[test]
    fn accepts_and_refuses_by_exit_code() {
        let t = Duration::from_secs(10);
        assert!(check(&sh("exit 0"), t, "ana", "1.2.3.4", b"x").is_ok());
        assert!(check(&sh("exit 1"), t, "ana", "1.2.3.4", b"x").is_err());
    }

    #[test]
    fn invalid_user_is_not_even_called() {
        let t = Duration::from_secs(10);
        assert!(check(&sh("exit 0"), t, "", "p", b"x").is_err());
        assert!(check(&sh("exit 0"), t, "a\nb", "p", b"x").is_err());
    }

    #[test]
    fn missing_program_refuses() {
        let cmd = vec!["openvnc-program-that-does-not-exist".to_string()];
        assert!(check(&cmd, Duration::from_secs(5), "ana", "p", b"x").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn password_goes_through_stdin() {
        let cmd = sh(r#"read -r p; [ "$OPENVNC_USER" = ana ] && [ "$p" = secret ]"#);
        let t = Duration::from_secs(10);
        assert!(check(&cmd, t, "ana", "p", b"secret\n").is_ok());
        assert!(check(&cmd, t, "ana", "p", b"other\n").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn timeout() {
        let r = check(&sh("sleep 5"), Duration::from_millis(200), "ana", "p", b"x");
        assert!(r.unwrap_err().contains("timeout"));
    }
}
