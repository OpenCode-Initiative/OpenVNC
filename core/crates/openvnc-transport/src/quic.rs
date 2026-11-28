//! QUIC (quinn) with separate streams per function.
//!
//! **Transport only**, no application logic (the native protocol is
//! phase 4). The connection uses TLS 1.3 with the same trust policies as
//! [`crate::tls`] and ALPN [`ALPN`]. Right after the handshake the client opens
//! four bidirectional streams and writes in the first byte of each one the
//! [`Channel`] it represents; the server accepts exactly those
//! four, with no repeats, before handing over the [`QuicSession`]. That way a
//! burst on the graphics channel does not delay input or control
//! (no head-of-line blocking between channels).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use openvnc_core::{Error, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
pub use quinn::{Connection, Endpoint, RecvStream, SendStream};

use crate::tls::{server_name_of, ClientTls, ServerIdentity};

/// ALPN of the OpenVNC QUIC transport (version 0, unstable).
pub const ALPN: &[u8] = b"openvnc-quic/0";

/// Maximum time for the peer to open the four channels.
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// Logical channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Channel {
    /// Control (negotiation, keepalive, shutdown).
    Control = 1,
    /// Input (keyboard, mouse): low latency.
    Input = 2,
    /// Graphics (screen updates): high volume.
    Graphics = 3,
    /// Metadata (clipboard, cursor, screen size).
    Metadata = 4,
}

impl Channel {
    /// All of them, in opening order.
    pub const ALL: [Channel; 4] = [
        Channel::Control,
        Channel::Input,
        Channel::Graphics,
        Channel::Metadata,
    ];

    fn from_tag(t: u8) -> Option<Channel> {
        Channel::ALL.into_iter().find(|c| *c as u8 == t)
    }
}

/// A bidirectional stream.
#[derive(Debug)]
pub struct ChannelStream {
    /// Sending side.
    pub send: SendStream,
    /// Receiving side.
    pub recv: RecvStream,
}

/// Established QUIC connection with the four channels open.
#[derive(Debug)]
pub struct QuicSession {
    /// Connection (statistics, shutdown, RTT).
    pub connection: Connection,
    /// Control channel.
    pub control: ChannelStream,
    /// Input channel.
    pub input: ChannelStream,
    /// Graphics channel.
    pub graphics: ChannelStream,
    /// Metadata channel.
    pub metadata: ChannelStream,
}

fn qerr(e: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("quic: {e}"))
}

fn transport_config() -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    // only the four channels; the peer cannot open more streams
    t.max_concurrent_bidi_streams(4u32.into());
    t.max_concurrent_uni_streams(0u32.into());
    t.keep_alive_interval(Some(Duration::from_secs(5)));
    t.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(30)).expect("30s fits"),
    ));
    Arc::new(t)
}

/// Creates a server endpoint at `addr`.
pub fn server_endpoint(addr: SocketAddr, id: &ServerIdentity) -> Result<Endpoint> {
    let tls = id.rustls_config(&[ALPN])?;
    let crypto = QuicServerConfig::try_from((*tls).clone()).map_err(qerr)?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    cfg.transport_config(transport_config());
    Ok(Endpoint::server(cfg, addr)?)
}

/// Accepts the next connection and its four channels. `Ok(None)` when the
/// endpoint was closed.
pub async fn accept(endpoint: &Endpoint) -> Result<Option<QuicSession>> {
    let Some(incoming) = endpoint.accept().await else {
        return Ok(None);
    };
    let conn = incoming.await.map_err(qerr)?;
    let res = tokio::time::timeout(OPEN_TIMEOUT, accept_channels(&conn)).await;
    match res {
        Ok(Ok(s)) => Ok(Some(s)),
        Ok(Err(e)) => {
            conn.close(1u32.into(), b"invalid channels");
            Err(e)
        }
        Err(_) => {
            conn.close(2u32.into(), b"timeout");
            Err(qerr("timeout waiting for the channels"))
        }
    }
}

async fn accept_channels(conn: &Connection) -> Result<QuicSession> {
    let mut slots: [Option<ChannelStream>; 4] = [None, None, None, None];
    for _ in 0..4 {
        let (send, mut recv) = conn.accept_bi().await.map_err(qerr)?;
        let mut tag = [0u8; 1];
        recv.read_exact(&mut tag).await.map_err(qerr)?;
        let ch = Channel::from_tag(tag[0]).ok_or_else(|| qerr("unknown channel"))?;
        let slot = &mut slots[ch as usize - 1];
        if slot.is_some() {
            return Err(qerr(format!("channel {ch:?} repeated")));
        }
        *slot = Some(ChannelStream { send, recv });
    }
    let [Some(control), Some(input), Some(graphics), Some(metadata)] = slots else {
        unreachable!("4 distinct channels out of 4 possible");
    };
    Ok(QuicSession {
        connection: conn.clone(),
        control,
        input,
        graphics,
        metadata,
    })
}

/// Connects to `addr`. `server_name` is validated according to `tls.trust`;
/// `host_key` identifies the server in `known_hosts` (TOFU).
pub async fn connect(
    addr: SocketAddr,
    server_name: &str,
    host_key: &str,
    tls: &ClientTls,
) -> Result<(Endpoint, QuicSession)> {
    let (rcfg, observed) = tls.rustls_config(host_key, &[ALPN])?;
    let crypto = QuicClientConfig::try_from((*rcfg).clone()).map_err(qerr)?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(transport_config());
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().expect("fixed")
    } else {
        "0.0.0.0:0".parse().expect("fixed")
    };
    let mut ep = Endpoint::client(bind)?;
    ep.set_default_client_config(cfg);
    // validates the name first (better message than quinn's)
    server_name_of(server_name)?;
    let name = server_name.trim_start_matches('[').trim_end_matches(']');
    let conn = ep
        .connect(addr, name)
        .map_err(qerr)?
        .await
        .map_err(|e| qerr(format!("handshake failed: {e}")))?;
    tls.commit(host_key, &observed)?;
    let mut streams = Vec::with_capacity(4);
    for ch in Channel::ALL {
        let (mut send, recv) = conn.open_bi().await.map_err(qerr)?;
        send.write_all(&[ch as u8]).await.map_err(qerr)?;
        streams.push(ChannelStream { send, recv });
    }
    let mut it = streams.into_iter();
    let mut next = || it.next().expect("4 streams");
    let session = QuicSession {
        connection: conn,
        control: next(),
        input: next(),
        graphics: next(),
        metadata: next(),
    };
    Ok((ep, session))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::Trust;

    fn ident() -> ServerIdentity {
        ServerIdentity::self_signed(&["localhost".into()]).unwrap()
    }

    #[tokio::test]
    async fn four_channels_echo_independently() {
        let id = ident();
        let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), &id).unwrap();
        let addr = ep.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut s = accept(&ep).await.unwrap().unwrap();
            // echoes each channel with its own prefix
            for (tag, ch) in [
                (b'c', &mut s.control),
                (b'i', &mut s.input),
                (b'g', &mut s.graphics),
                (b'm', &mut s.metadata),
            ] {
                let mut b = [0u8; 4];
                ch.recv.read_exact(&mut b).await.unwrap();
                ch.send.write_all(&[tag]).await.unwrap();
                ch.send.write_all(&b).await.unwrap();
            }
            s.connection.closed().await;
        });
        let tls = ClientTls {
            trust: Trust::Pinned(id.fingerprint()),
        };
        let (ep, mut s) = connect(addr, "localhost", "x", &tls).await.unwrap();
        for (tag, ch) in [
            (b'c', &mut s.control),
            (b'i', &mut s.input),
            (b'g', &mut s.graphics),
            (b'm', &mut s.metadata),
        ] {
            ch.send.write_all(b"ping").await.unwrap();
            let mut b = [0u8; 5];
            ch.recv.read_exact(&mut b).await.unwrap();
            assert_eq!(b[0], tag);
            assert_eq!(&b[1..], b"ping");
        }
        s.connection.close(0u32.into(), b"end");
        ep.wait_idle().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_pin_fails_handshake() {
        let id = ident();
        let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), &id).unwrap();
        let addr = ep.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = accept(&ep).await;
        });
        let tls = ClientTls {
            trust: Trust::Pinned(ident().fingerprint()),
        };
        let e = connect(addr, "localhost", "x", &tls).await.unwrap_err();
        assert!(e.to_string().contains("handshake"), "{e}");
    }

    #[tokio::test]
    async fn duplicate_channel_is_rejected() {
        let id = ident();
        let ep = server_endpoint("127.0.0.1:0".parse().unwrap(), &id).unwrap();
        let addr = ep.local_addr().unwrap();
        let srv = tokio::spawn(async move { accept(&ep).await.map(|_| ()) });
        // "manual" client that opens the control channel twice
        let (rcfg, _) = ClientTls {
            trust: Trust::Pinned(id.fingerprint()),
        }
        .rustls_config("x", &[ALPN])
        .unwrap();
        let mut cep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        cep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from((*rcfg).clone()).unwrap(),
        )));
        let conn = cep.connect(addr, "localhost").unwrap().await.unwrap();
        let mut keep = Vec::new();
        for _ in 0..2 {
            let (mut s, r) = conn.open_bi().await.unwrap();
            s.write_all(&[Channel::Control as u8]).await.unwrap();
            keep.push((s, r));
        }
        let e = srv.await.unwrap().unwrap_err();
        assert!(e.to_string().contains("repeated"), "{e}");
    }
}
