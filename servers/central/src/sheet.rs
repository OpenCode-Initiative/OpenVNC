//! Printable connection sheet: the data to type by hand on the left and, on
//! the right, the QR code that sets the phone up.

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use qrcode::render::svg;
use qrcode::{EcLevel, QrCode};

use openvnc_security::enroll::Enrollment;

use crate::config::Config;
use crate::http::html_escape;
use crate::store::{Machine, Store};

/// A sheet ready to be saved.
pub struct Sheet {
    /// Self-contained HTML page.
    pub html: String,
    /// Something the administrator should know.
    pub warning: Option<String>,
}

/// Builds the sheet of `user`, optionally for one machine.
pub fn build(
    cfg: &Config,
    st: &Store,
    ca_pem: &str,
    user: &str,
    machine: Option<&str>,
) -> Result<Sheet> {
    let target: Option<(&str, &Machine)> = match machine {
        Some(id) => Some((id, st.machines.get(id).context("machine not found")?)),
        None => None,
    };
    let mut warning = None;
    match st.users.get(user) {
        Some(u) if u.disabled => bail!("user is disabled"),
        Some(_) => {
            if let Some((id, _)) = target {
                if st.effective(user, id).is_none() {
                    bail!("{user} has no grant on {id} (see the grant command)");
                }
            }
        }
        None if cfg.ldap.is_none() => {
            bail!("user not found (and Active Directory is not configured)")
        }
        None => {
            warning = Some(format!(
                "{user} is not a local user: Active Directory checks the account and its \
                 groups at sign-in, so confirm that it has access"
            ));
        }
    }

    let ca = der(ca_pem)?;
    let fingerprint = openvnc_transport::tls::fingerprint(&ca);
    let enrollment = Enrollment {
        url: cfg.issuer.clone(),
        user: user.to_owned(),
        machine: target.map(|(id, _)| id.to_owned()).unwrap_or_default(),
        machine_name: target.map(|(_, m)| m.name.clone()).unwrap_or_default(),
        ca,
    };
    let link = enrollment.to_link().map_err(anyhow::Error::msg)?;
    let qr = QrCode::with_error_correction_level(link.as_bytes(), EcLevel::M)
        .map_err(|e| anyhow::anyhow!("cannot build the QR code: {e}"))?
        .render::<svg::Color>()
        .min_dimensions(600, 600)
        .build();
    // the page embeds the SVG element, without the XML declaration
    let qr = &qr[qr.find("<svg").context("unexpected QR code output")?..];

    let mut rows = vec![
        ("Central server address", cfg.issuer.clone()),
        ("User", user.to_owned()),
        (
            "Password",
            "Your company password (it is never printed)".to_owned(),
        ),
    ];
    if let Some((id, m)) = target {
        rows.push(("Computer", format!("{} ({id})", m.name)));
        rows.push(("Computer address", format!("{}:{}", m.address, m.port)));
    }
    let base = cfg.issuer.trim_end_matches('/');
    rows.push(("CA certificate (computers)", format!("{base}/ca.pem")));
    rows.push(("CA fingerprint (SHA-256)", fingerprint));

    Ok(Sheet {
        html: page(&rows, qr),
        warning,
    })
}

/// DER bytes of the first certificate of a PEM file.
fn der(pem: &str) -> Result<Vec<u8>> {
    let body: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .map(str::trim)
        .collect();
    if body.is_empty() {
        bail!("CA certificate not found");
    }
    STANDARD.decode(body).context("invalid CA certificate")
}

fn page(rows: &[(&str, String)], qr: &str) -> String {
    let rows: String = rows
        .iter()
        .map(|(label, value)| {
            format!(
                "<dt>{}</dt><dd>{}</dd>\n",
                html_escape(label),
                html_escape(value)
            )
        })
        .collect();
    let icon = include_str!("../../../assets/brand/openvnc.svg");
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OpenVNC connection sheet</title>
<style>
@page {{ size: A4 landscape; margin: 12mm; }}
body {{ font-family: system-ui, sans-serif; color: #000; background: #fff; margin: 16px; }}
header {{ display: flex; align-items: center; gap: 4mm; margin-bottom: 8mm; }}
header svg {{ width: 14mm; height: 14mm; }}
h1 {{ font-size: 18pt; margin: 0; color: #0B1B3A; }}
h1 span {{ color: #1E6BFF; }}
main {{ display: grid; grid-template-columns: 1fr auto; gap: 10mm; align-items: start; }}
dt {{ font-size: 9pt; color: #5B6B85; margin-top: 4mm; }}
dd {{ font-family: ui-monospace, Consolas, monospace; font-size: 13pt; margin: 1mm 0 0; overflow-wrap: anywhere; }}
main svg {{ width: 90mm; height: 90mm; display: block; }}
@media (max-width: 700px) {{ main {{ grid-template-columns: 1fr; }} main svg {{ width: 100%; height: auto; }} }}
</style>
</head>
<body>
<header>
{icon}<h1>Open<span>VNC</span> connection sheet</h1>
</header>
<main>
<section>
<dl>
{rows}</dl>
</section>
<section aria-label="QR code">
{qr}
</section>
</main>
</body>
</html>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_escaped() {
        let html = page(&[("User", "<script>".into())], "<svg></svg>");
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>"));
    }

    #[test]
    fn reads_the_certificate_body() {
        let pem = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        assert_eq!(der(pem).unwrap(), [1, 2, 3]);
        assert!(der("nothing").is_err());
    }
}
