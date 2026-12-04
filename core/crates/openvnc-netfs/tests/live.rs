//! Security and performance checks against real servers.
//!
//! Ignored by default: they need a server. Point them at one with
//! environment variables, then run
//! `cargo test -p openvnc-netfs --test live -- --ignored --nocapture`:
//!
//! - `NETFS_PROTO`: ftp, ftps, sftp, scp or smb
//! - `NETFS_HOST`, `NETFS_PORT`, `NETFS_USER`, `NETFS_PASS`
//! - `NETFS_SHARE`: SMB share name, or the FTP/SSH folder to work in
//!   (it must be writable; the tests create and delete `openvnc-live-*`)
//! - `NETFS_MB`: payload size for the throughput test (default 64)
//! - `NETFS_CA`: DER file of an extra CA to trust for FTPS (test servers)
//! - `NETFS_KNOWN_HOSTS`: SSH known hosts file to use instead of the user's
//! - `NETFS_EXPECT_REJECT=1`: `live_security` only checks that the
//!   connection is refused (untrusted certificate, changed host key)

use std::time::Instant;

use openvnc_netfs::{connect, Proto, RemoteFs, Target};

fn target() -> Option<Target> {
    let v = |k: &str| std::env::var(k).ok();
    let proto = match v("NETFS_PROTO")?.as_str() {
        "ftp" => Proto::Ftp,
        "ftps" => Proto::Ftps,
        "sftp" => Proto::Sftp,
        "scp" => Proto::Scp,
        "smb" => Proto::Smb,
        p => panic!("unknown NETFS_PROTO {p}"),
    };
    Some(Target {
        proto,
        host: v("NETFS_HOST")?,
        port: v("NETFS_PORT").and_then(|p| p.parse().ok()).unwrap_or(0),
        user: v("NETFS_USER").unwrap_or_default(),
        password: v("NETFS_PASS").unwrap_or_default(),
        share: v("NETFS_SHARE").unwrap_or_default(),
    })
}

/// Folder the tests work in (SMB paths are relative to the share).
fn work_dir(t: &Target, test: &str) -> String {
    let base = if t.proto == Proto::Smb {
        ""
    } else {
        t.share.trim_end_matches('/')
    };
    format!("{base}/openvnc-live-{test}-{}", std::process::id())
}

fn setup() {
    if let Ok(p) = std::env::var("NETFS_CA") {
        openvnc_netfs::ftp::trust_ftps_root(std::fs::read(p).expect("NETFS_CA"));
    }
    if let Ok(p) = std::env::var("NETFS_KNOWN_HOSTS") {
        openvnc_netfs::ssh::set_known_hosts(p);
    }
}

fn session(test: &str) -> Option<(Target, Box<dyn RemoteFs>, String)> {
    setup();
    let t = target()?;
    if std::env::var("NETFS_EXPECT_REJECT").is_ok_and(|v| v == "1") {
        match connect(&t) {
            Ok(_) => panic!("{:?}: connection accepted, expected a refusal", t.proto),
            Err(e) => println!("{:?}: refused as expected: {e}", t.proto),
        }
        return None;
    }
    let fs = connect(&t).expect("connect");
    let dir = work_dir(&t, test);
    Some((t, fs, dir))
}

#[test]
#[ignore = "needs a server, see the module docs"]
fn live_security() {
    let Some((t, mut fs, dir)) = session("sec") else {
        eprintln!("NETFS_* not set, skipping");
        return;
    };
    fs.mkdir(&dir).unwrap();

    // Command injection through names is refused before reaching the wire.
    for bad in ["x\r\nDELE y", "x\nRMD /", "x\0y"] {
        assert!(fs.mkdir(&format!("{dir}/{bad}")).is_err(), "{bad:?}");
        assert!(fs.stat(&format!("{dir}/{bad}")).is_err(), "{bad:?}");
    }
    // SCP option injection: a name starting with a dash is just a name.
    let dash = format!("{dir}/-oProxyCommand=x");
    fs.upload(&dash, &mut &b"ok"[..], 2, &mut |_| {}).unwrap();
    let mut back = Vec::new();
    fs.download(&dash, &mut back, &mut |_| {}).unwrap();
    assert_eq!(back, b"ok");
    fs.remove(&dash, false).unwrap();
    // Listings never carry names that could escape a local folder.
    for e in fs.list(&dir).unwrap() {
        assert!(openvnc_netfs::safe_name(&e.name), "{:?}", e.name);
    }
    fs.remove(&dir, true).unwrap();
    drop(fs);
    // Wrong password is refused, and the error does not echo it. An empty
    // user means "the current session" (SMB on Windows), so name one.
    let mut wrong = t.clone();
    wrong.password = "definitely-wrong-password-1234".into();
    if wrong.user.is_empty() {
        wrong.user = "openvnc-no-such-user".into();
    }
    match connect(&wrong) {
        Ok(_) => panic!("wrong password accepted"),
        Err(e) => assert!(!e.to_string().contains(&wrong.password)),
    }
    // The password never appears in Debug output (logs).
    assert!(!format!("{t:?}").contains(&t.password) || t.password.is_empty());
    // Hostile host names are refused.
    let mut evil = t.clone();
    evil.host = "a.example\nb.example ssh-ed25519 AAAA".into();
    assert!(connect(&evil).is_err());
}

#[test]
#[ignore = "needs a server, see the module docs"]
fn live_throughput() {
    let Some((t, mut fs, dir)) = session("perf") else {
        eprintln!("NETFS_* not set, skipping");
        return;
    };
    let mb: usize = std::env::var("NETFS_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    let data: Vec<u8> = (0..mb << 20).map(|i| (i * 31 % 251) as u8).collect();
    fs.mkdir(&dir).unwrap();
    let file = format!("{dir}/big.bin");

    let t0 = Instant::now();
    fs.upload(&file, &mut &data[..], data.len() as u64, &mut |_| {})
        .unwrap();
    let up = t0.elapsed().as_secs_f64();
    let mut back = Vec::with_capacity(data.len());
    let t0 = Instant::now();
    fs.download(&file, &mut back, &mut |_| {}).unwrap();
    let down = t0.elapsed().as_secs_f64();
    assert!(back == data, "content changed in transit");

    // Many small files: the per-request overhead.
    let t0 = Instant::now();
    for i in 0..100 {
        fs.upload(&format!("{dir}/s{i}"), &mut &b"tiny"[..], 4, &mut |_| {})
            .unwrap();
    }
    let small = t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    let n = fs.list(&dir).unwrap().len();
    let list = t0.elapsed().as_secs_f64();
    assert_eq!(n, 101);

    println!(
        "{:?}: up {:.1} MB/s, down {:.1} MB/s, 100 small files {:.2} s, list {:.3} s",
        t.proto,
        mb as f64 / up,
        mb as f64 / down,
        small,
        list
    );
    for i in 0..100 {
        fs.remove(&format!("{dir}/s{i}"), false).unwrap();
    }
    fs.remove(&file, false).unwrap();
    fs.remove(&dir, true).unwrap();
}
