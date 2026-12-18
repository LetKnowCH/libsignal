//
// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
//

use async_trait::async_trait;
use libsignal_account_keys::BACKUP_KEY_LEN;
use libsignal_net::auth::Auth;
use libsignal_net::enclave::{
    EnclaveEndpoint, IntoAttestedConnection, NewHandshake, PpssSetup, SvrBEndpoint, SvrBFlavor,
};
use libsignal_net::env::SvrBEnv;
use libsignal_net::infra::errors::TransportConnectError;
use libsignal_net::infra::tcp_ssl::InvalidProxyConfig;
use libsignal_net::svr::SvrConnection;
use libsignal_net::svrb as svrb_impl;
use libsignal_net::svrb::traits::SvrBConnect;
use libsignal_net::svrb::{BackupRestoreResponse, BackupStoreResponse};
use libsignal_net::ws::WebSocketServiceConnectError;
// Re-export the error type for FFI implementations
pub use svrb_impl::Error;

use crate::net::ConnectionManager;
use crate::*;

bridge_as_handle!(BackupStoreResponse);
bridge_as_handle!(BackupRestoreResponse);

pub type BackupKeyBytes = [u8; BACKUP_KEY_LEN];

pub struct SvrBConnectImpl<'a> {
    pub connection_manager: &'a ConnectionManager,
    // TODO: replace this with a method of selecting the enclave endpoint.
    pub endpoint: &'a SvrBEndpoint<'a>,
    pub auth: &'a Auth,
}

#[async_trait]
impl SvrBConnect for SvrBConnectImpl<'_> {
    type Env = SvrBEnv<'static>;

    async fn connect(&self) -> <Self::Env as PpssSetup>::ConnectionResults {
        let Self {
            connection_manager,
            auth,
            endpoint,
        } = self;

        match endpoint {
            SvrBEndpoint::Sgx(endpoint) => connect_endpoint(connection_manager, endpoint, auth).await,
            SvrBEndpoint::Nitro(endpoint) => connect_endpoint(connection_manager, endpoint, auth).await,
        }
    }
}

async fn connect_endpoint<Enclave: SvrBFlavor + NewHandshake>(
    connection_manager: &ConnectionManager,
    endpoint: &EnclaveEndpoint<'_, Enclave>,
    auth: &Auth,
) -> <SvrBEnv<'static> as PpssSetup>::ConnectionResults {
    let (connection_resources, route_provider) = connection_manager
        .enclave_connection_resources(endpoint)
        .map_err(|InvalidProxyConfig| {
            WebSocketServiceConnectError::from(TransportConnectError::InvalidConfiguration)
        })?;

    SvrConnection::connect(
        connection_resources.as_connection_resources(),
        endpoint.domain_config.connect.service,
        route_provider,
        endpoint.ws_config,
        &endpoint.params,
        auth,
    )
    .await
    .map(IntoAttestedConnection::into_labeled_connection)
}
