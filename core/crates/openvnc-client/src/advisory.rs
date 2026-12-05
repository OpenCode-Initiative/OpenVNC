//! Security advisories about protocol versions that are still supported
//! (`docs/adr/0001-protocol-compatibility.md`). Nothing is removed; the user
//! is warned.

/// A known risk of a supported protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Advisory {
    /// Permanent identifier.
    pub id: &'static str,
    /// Short description.
    pub title: &'static str,
    /// Page explaining the risk and what to do.
    pub url: &'static str,
}

macro_rules! advisory {
    ($name:ident, $id:literal, $title:literal) => {
        #[doc = $title]
        pub const $name: Advisory = Advisory {
            id: $id,
            title: $title,
            url: concat!(
                "https://github.com/OpenCode-Initiative/OpenVNC/blob/main/docs/advisories/",
                $id,
                ".md"
            ),
        };
    };
}

advisory!(
    LEGACY_VNC_AUTH,
    "OVSA-0001",
    "Legacy VNC Authentication (DES)"
);
advisory!(UNENCRYPTED, "OVSA-0002", "Connection without encryption");
advisory!(
    IDLE_CAPTURE,
    "OVSA-0003",
    "Host before 1.0.1 captures the screen while idle"
);

/// What applies to an established connection.
pub fn for_connection(encrypted: bool, legacy_auth: bool) -> Vec<Advisory> {
    let mut v = Vec::new();
    if legacy_auth {
        v.push(LEGACY_VNC_AUTH);
    }
    if !encrypted {
        v.push(UNENCRYPTED);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warns_only_about_risky_connections_and_every_page_exists() {
        assert!(for_connection(true, false).is_empty());
        assert_eq!(for_connection(false, true), [LEGACY_VNC_AUTH, UNENCRYPTED]);
        let docs =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/advisories");
        for a in [LEGACY_VNC_AUTH, UNENCRYPTED, IDLE_CAPTURE] {
            assert!(docs.join(format!("{}.md", a.id)).is_file(), "{}", a.id);
            assert!(a.url.ends_with(&format!("{}.md", a.id)));
        }
    }
}
