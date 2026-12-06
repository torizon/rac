// Copyright 2023 Toradex A.G.
// SPDX-License-Identifier: Apache-2.0

use crate::data_type::RacConfig;
use crate::data_type::*;
use crate::local_session::{EmbeddedSession, SessionLifecycle};
use crate::torizon::TorizonClient;
use color_eyre::{eyre, eyre::bail};
use russh::client::Config;
use russh::keys::ssh_key;
use russh::keys::*;
use russh::*;
use socket2::TcpKeepalive;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use uuid::Uuid;

use crate::Event;
use crate::data_type::DeviceSession;
use chrono::Utc;
use eyre::Context;
use log::*;
use tokio::sync::broadcast::Sender;
use tokio::task::JoinHandle;

use crate::Result;

#[derive(Debug)]
pub struct Client {
    pub(crate) server_public_key: ssh_key::PublicKey,
    pub(crate) user_allowed_keys: Vec<ssh_key::PublicKey>,
    pub(crate) shell: Option<PathBuf>,
    pub(crate) session_type: Arc<LocalSession>,
}

impl client::Handler for Client {
    type Error = eyre::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool> {
        let PublicKeyOrCertificate::PublicKey { key: given_key, .. } = server_public_key else {
            return Ok(false);
        };

        if given_key.key_data() == self.server_public_key.key_data() {
            log::info!("Accepting server public key: {}", given_key.to_openssh()?);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    #[allow(clippy::similar_names)]
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<russh::client::Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut russh::client::Session,
    ) -> Result<()> {
        reply.accept().await;

        log::info!(
            "Received connection from {} on {}:{} handling with {:?}",
            originator_address,
            connected_address,
            connected_port,
            self.session_type,
        );

        match self.session_type.as_ref() {
            LocalSession::Embedded(session) => session.handle(self, channel).await?,
            LocalSession::TargetHost(session) => session.handle(self, channel).await?,
            LocalSession::SpawnedSshd(session) => session.handle(self, channel).await?,
        }

        Ok(())
    }
}

async fn connect_ssh<A: tokio::net::ToSocketAddrs>(
    ssh_config: Arc<Config>,
    addr: A,
    handler: Client,
) -> Result<russh::client::Handle<Client>> {
    let socket = TcpStream::connect(addr).await?;
    let sock_ref = socket2::SockRef::from(&socket);

    let mut ka = TcpKeepalive::new();
    ka = ka.with_time(Duration::from_secs(20));
    ka = ka.with_interval(Duration::from_secs(20));
    sock_ref.set_tcp_keepalive(&ka)?;

    let session = russh::client::connect_stream(ssh_config, socket, handler).await?;

    Ok(session)
}

pub async fn start(
    config: &RacConfig,
    ras_session: &SshSession,
    local_session: Arc<LocalSession>,
) -> crate::Result<russh::client::Handle<Client>> {
    let ssh_config = russh::client::Config::default();
    let ssh_config = Arc::new(ssh_config);

    let shell =
        if let LocalSession::Embedded(EmbeddedSession { shell, .. }) = local_session.as_ref() {
            Some(shell.clone())
        } else {
            None
        };

    let sh = Client {
        server_public_key: ras_session.ra_server_ssh_pubkey.clone(),
        user_allowed_keys: ras_session.authorized_pubkeys.clone(),
        session_type: local_session,
        shell,
    };

    let seckey = russh::keys::load_secret_key(&config.device.ssh_private_key_path, None)?;

    log::info!("ssh to {}", ras_session.ra_server_url.as_str(),);

    let Some(server_host) = ras_session.ra_server_url.domain() else {
        bail!(
            "invalid ras_session.ra_server_url: {:?} no domain",
            ras_session.ra_server_url
        );
    };

    let Some(server_port) = ras_session.ra_server_url.port() else {
        bail!(
            "invalid ras_session.ra_server_url: {:?} no port",
            ras_session.ra_server_url
        );
    };

    let mut session = connect_ssh(ssh_config, (server_host, server_port), sh).await?;

    let device_uuid = Uuid::parse_str(ras_session.ra_server_url.username())?;

    let auth_res = session
        .authenticate_publickey(
            device_uuid.to_string(),
            PrivateKeyWithHashAlg::new(
                Arc::new(seckey),
                session.best_supported_rsa_hash().await?.flatten(),
            ),
        )
        .await?;

    if !auth_res.success() {
        bail!("Could not authenticate to ssh server")
    }

    log::info!(
        "requesting remote port forwarding to localhost:{} (-R)",
        ras_session.reverse_port
    );

    let reverse_port: u32 = ras_session.reverse_port.into();

    let allocated_port = session.tcpip_forward("127.0.0.1", reverse_port).await?;

    if allocated_port != reverse_port {
        log::info!("Allocated port is not the requested port ({reverse_port})");
    }

    Ok(session)
}

#[derive(Debug)]
pub struct SshPolling {
    ras_client: TorizonClient,
    rac_cfg: RacConfig,
    handler: Option<JoinHandle<crate::Result<()>>>,
    handler_ch: Option<Sender<Event>>,
}

impl SshPolling {
    pub fn new(ras_client: TorizonClient, ras_cfg: RacConfig) -> Self {
        Self {
            ras_client,
            rac_cfg: ras_cfg,
            handler: None,
            handler_ch: None,
        }
    }

    async fn poll_for_new_sessions(&self) -> Result<Option<DeviceSession>> {
        let session = self
            .ras_client
            .get_session()
            .await
            .wrap_err("Could not get session data from server")?;

        let session = match session {
            None => {
                debug!("No sessions available for this device");
                return Ok(None);
            }
            Some(s) => s,
        };

        debug!("{session:?}");
        info!("Received new session");

        if Utc::now() > session.ssh.expires_at {
            warn!("session expired at {}", session.ssh.expires_at);
        }

        Ok(Some(session))
    }

    pub async fn forward(&mut self, event: Event) -> crate::Result<()> {
        if self.handler.is_some() {
            if let Some(rx) = &self.handler_ch {
                rx.send(event)?;
            } else {
                debug!("error, there is a handler but no channel, this should not happen");
            }
        }

        Ok(())
    }

    pub async fn poll(&mut self) {
        if let Some(h) = &mut self.handler {
            if h.is_finished() {
                match h.await {
                    Ok(Ok(_)) => {
                        debug!("ssh session loop finished");
                    }
                    Ok(Err(err)) => {
                        error!("error in ssh loop: {err:?}");
                    }
                    Err(err) => warn!("error in ssh session loop: {:?}", err),
                }
                self.handler = None;
                self.handler_ch = None;
            } else {
                info!("in ssh session loop, ignoring poll");
                return;
            }
        }

        match self.poll_for_new_sessions().await {
            Ok(Some(session)) => {
                let (loop_ch_tx, loop_ch_rx) = tokio::sync::broadcast::channel::<Event>(1);

                let handler = tokio::spawn(crate::keep_session_loop(
                    self.rac_cfg.clone(),
                    self.ras_client.clone(),
                    session,
                    loop_ch_rx,
                ));

                self.handler = Some(handler);
                self.handler_ch = Some(loop_ch_tx);
            }
            Ok(None) => info!("no sessions available in RAS"),
            Err(err) => error!("could not get sessions, trying later {err:?}"),
        }
    }
}
