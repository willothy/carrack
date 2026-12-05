//! TXT lookups, for proving control of a domain with a DNS record.

use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use hickory_resolver::{
    TokioResolver,
    config::{NameServerConfig, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::rr::RData,
};
use tokio::sync::Mutex;

#[derive(Clone, Debug, Default)]
pub enum Dns {
    /// The system's resolver.
    #[default]
    System,
    /// One DNS server, over UDP and TCP.
    Server(SocketAddr),
    /// Fixed answers, for tests: name to TXT strings.
    Static(Arc<Mutex<HashMap<String, Vec<String>>>>),
}

impl Dns {
    /// The TXT strings at `name` (each record's strings joined); none when it
    /// has no TXT records. Errors describe why the lookup failed.
    pub async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        let resolver = match self {
            Self::Static(records) => return Ok(records.lock().await.get(name).cloned().unwrap_or_default()),
            Self::System => TokioResolver::builder_tokio()
                .map_err(|e| format!("reading the system DNS configuration: {e}"))?
                .build()
                .map_err(|e| format!("building the DNS resolver: {e}"))?,
            Self::Server(addr) => {
                let mut server = NameServerConfig::udp_and_tcp(addr.ip());
                for connection in &mut server.connections {
                    connection.port = addr.port();
                }
                TokioResolver::builder_with_config(
                    ResolverConfig::from_name_servers(vec![server]),
                    TokioRuntimeProvider::default(),
                )
                .build()
                .map_err(|e| format!("building the DNS resolver: {e}"))?
            }
        };
        let lookup = match resolver.txt_lookup(name).await {
            Ok(lookup) => lookup,
            Err(err) if err.is_no_records_found() || err.is_nx_domain() => return Ok(Vec::new()),
            Err(err) => return Err(format!("looking up TXT records for {name}: {err}")),
        };
        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::TXT(txt) => {
                    Some(txt.txt_data.iter().map(|part| String::from_utf8_lossy(part).into_owned()).collect())
                }
                _ => None,
            })
            .collect())
    }
}
