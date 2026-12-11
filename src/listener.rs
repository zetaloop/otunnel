use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU16,
    path::PathBuf,
    time::Duration,
};

use anyhow::{Context, Result};
use axum::extract::{Request, connect_info::Connected};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use tokio::net::TcpListener;
use url::Url;

use crate::{config::Health, net::Io};

pub(crate) fn loopback_address(address: &str) -> bool {
    address
        .parse::<SocketAddr>()
        .is_ok_and(|address| address.ip().to_canonical().is_loopback())
}

fn local_authority(authority: &str) -> bool {
    let (host_is_local, suffix) = if let Some(address) = authority.strip_prefix('[') {
        let Some((host, suffix)) = address.split_once(']') else {
            return false;
        };
        (
            host.parse::<Ipv6Addr>()
                .is_ok_and(|ip| IpAddr::V6(ip).to_canonical().is_loopback()),
            suffix,
        )
    } else {
        let host = authority.split(':').next().unwrap_or_default();
        let suffix = &authority[host.len()..];
        let host = host.strip_suffix('.').unwrap_or(host);
        (
            host.eq_ignore_ascii_case("localhost")
                || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback()),
            suffix,
        )
    };
    host_is_local
        && (suffix.is_empty()
            || suffix.strip_prefix(':').is_some_and(|port| {
                port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<NonZeroU16>().is_ok()
            }))
}

#[derive(Clone, Debug)]
pub(crate) struct Peer {
    pub remote: String,
    pub local: String,
}
impl Peer {
    pub fn is_local(&self) -> bool {
        self.remote == "local" || loopback_address(&self.remote)
    }

    pub fn local_host(&self, request: &Request) -> bool {
        self.remote == "local"
            || request
                .uri()
                .authority()
                .map(http::uri::Authority::as_str)
                .or_else(|| request.headers().get("host")?.to_str().ok())
                .is_some_and(local_authority)
    }
}
impl Connected<axum::serve::IncomingStream<'_, Listener>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, Listener>) -> Self {
        stream.remote_addr().clone()
    }
}

pub(crate) enum Listener {
    Tcp(TcpListener),
    Local(Local),
}
impl Listener {
    pub async fn bind(config: &Health) -> Result<(Self, String)> {
        if let Some(socket) = &config.unix_socket {
            let path = std::path::absolute(socket)?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let url = format!(
                "http+unix://{}",
                URL_SAFE_NO_PAD.encode(path.to_string_lossy().as_bytes())
            );
            return Ok((Self::Local(Local::bind(path)?), url));
        }
        let address = config.listen_addr.clone();
        let address = if address.starts_with(':') {
            format!("0.0.0.0{address}")
        } else {
            address
        };
        let listener = TcpListener::bind(&address)
            .await
            .with_context(|| format!("bind health listener {address}"))?;
        let bound = listener.local_addr()?;
        let host = address
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or("")
            .trim_matches(['[', ']']);
        let mut url = Url::parse("http://localhost")?;
        if bound.ip().to_canonical().is_loopback() && !host.eq_ignore_ascii_case("localhost") {
            url.set_ip_host(bound.ip())
                .map_err(|_| anyhow::anyhow!("invalid health host"))?;
        } else if !host.is_empty() && !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified()) {
            url.set_host(Some(host))?;
        }
        url.set_port(Some(bound.port()))
            .map_err(|_| anyhow::anyhow!("invalid health port"))?;
        Ok((
            Self::Tcp(listener),
            url.as_str().trim_end_matches('/').to_owned(),
        ))
    }
}

impl axum::serve::Listener for Listener {
    type Io = Box<dyn Io>;
    type Addr = Peer;
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let result: io::Result<(Self::Io, Self::Addr)> = match self {
                Self::Tcp(listener) => {
                    TcpListener::accept(listener)
                        .await
                        .and_then(|(stream, remote)| {
                            let peer = Peer {
                                remote: remote.to_string(),
                                local: stream.local_addr()?.to_string(),
                            };
                            Ok((Box::new(stream) as Box<dyn Io>, peer))
                        })
                }
                Self::Local(listener) => listener.accept().await.map(|stream| {
                    (
                        stream,
                        Peer {
                            remote: "local".into(),
                            local: "local".into(),
                        },
                    )
                }),
            };
            match result {
                Ok(connection) => return connection,
                Err(error) => {
                    tracing::warn!(%error, "health listener could not accept a connection");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }
    fn local_addr(&self) -> io::Result<Peer> {
        let local = match self {
            Self::Tcp(listener) => listener.local_addr()?.to_string(),
            Self::Local(listener) => listener.path.display().to_string(),
        };
        Ok(Peer {
            remote: local.clone(),
            local,
        })
    }
}

pub(crate) struct Local {
    path: PathBuf,
    #[cfg(unix)]
    listener: Option<tokio::net::UnixListener>,
    #[cfg(windows)]
    listener: Option<async_io::Async<socket2::Socket>>,
}
impl Local {
    #[cfg(unix)]
    fn bind(path: PathBuf) -> io::Result<Self> {
        Ok(Self {
            listener: Some(tokio::net::UnixListener::bind(&path)?),
            path,
        })
    }
    #[cfg(windows)]
    fn bind(path: PathBuf) -> io::Result<Self> {
        let listener = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        listener.bind(&socket2::SockAddr::unix(&path)?)?;
        listener.listen(128)?;
        Ok(Self {
            path,
            listener: Some(async_io::Async::new(listener)?),
        })
    }
    #[cfg(unix)]
    async fn accept(&self) -> io::Result<Box<dyn Io>> {
        Ok(Box::new(
            self.listener
                .as_ref()
                .expect("bound socket")
                .accept()
                .await?
                .0,
        ))
    }
    #[cfg(windows)]
    async fn accept(&self) -> io::Result<Box<dyn Io>> {
        let (socket, _) = self
            .listener
            .as_ref()
            .expect("bound socket")
            .read_with(|listener| listener.accept())
            .await?;
        Ok(Box::new(crate::net::Socket(async_io::Async::new(socket)?)))
    }
}
impl Drop for Local {
    fn drop(&mut self) {
        drop(self.listener.take());
        if let Err(error) = std::fs::remove_file(&self.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(%error, "could not remove health socket");
        }
    }
}
