//! TXT lookups for company domain verification.

use std::{collections::HashMap, sync::Arc};

use gantry_core::{Error, Result};
use hickory_resolver::{TokioResolver, proto::rr::RData};
use tokio::sync::Mutex;

#[derive(Clone)]
pub enum Dns {
    /// The system's resolver.
    System,
    /// Fixed answers, for tests: name to TXT strings.
    Static(Arc<Mutex<HashMap<String, Vec<String>>>>),
}

impl Dns {
    /// The TXT strings at `name`; none when it has no TXT records.
    pub async fn txt(&self, name: &str) -> Result<Vec<String>> {
        match self {
            Self::Static(records) => Ok(records.lock().await.get(name).cloned().unwrap_or_default()),
            Self::System => {
                let resolver = TokioResolver::builder_tokio()
                    .map_err(|e| Error::internal(format!("reading the system DNS configuration: {e}")))?
                    .build()
                    .map_err(|e| Error::internal(format!("building the DNS resolver: {e}")))?;
                let lookup = match resolver.txt_lookup(name).await {
                    Ok(lookup) => lookup,
                    Err(err) if err.is_no_records_found() || err.is_nx_domain() => return Ok(Vec::new()),
                    Err(err) => return Err(Error::upstream(format!("looking up TXT records for {name}: {err}"))),
                };
                Ok(lookup
                    .answers()
                    .iter()
                    .filter_map(|record| match &record.data {
                        RData::TXT(txt) => Some(
                            txt.txt_data
                                .iter()
                                .map(|part| String::from_utf8_lossy(part).into_owned())
                                .collect::<String>(),
                        ),
                        _ => None,
                    })
                    .collect())
            }
        }
    }
}
