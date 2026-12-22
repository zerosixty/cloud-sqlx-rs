//! The DNS records of a name that isn't from Cloud SQL.

use std::net::SocketAddr;

use hickory_resolver::{
    ResolverBuilder, TokioResolver,
    config::{ConnectionConfig, NameServerConfig, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::rr::{RData, RecordType},
};

use crate::{Error, instance::InstanceName, resolve::DnsName};

/// The longest chain of names.
const STEPS: usize = 10;

/// The end of a chain of names.
pub(crate) enum Found {
    Instance(InstanceName),
    /// A name that Cloud SQL made, so the Admin API knows its instance.
    Name(DnsName),
}

/// Follows the CNAME records to a TXT record with a connection name, or to a name that Cloud SQL
/// made. Without a server, it asks the ones of the system.
pub(crate) async fn follow(name: &DnsName, server: Option<SocketAddr>) -> Result<Found, Error> {
    // A new resolver has no old answers, and it knows the network that the system has now.
    let resolver = match server {
        None => TokioResolver::builder_tokio().and_then(ResolverBuilder::build),
        Some(server) => {
            let mut connection = ConnectionConfig::udp();
            connection.port = server.port();
            let server = NameServerConfig::new(server.ip(), true, vec![connection]);
            let config = ResolverConfig::from_name_servers(vec![server]);
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default()).build()
        }
    }
    .map_err(|error| Error::caused("can't read the DNS settings of the system", &error))?;
    let mut next = name.clone();
    for _ in 0..STEPS {
        if next.region().is_some() {
            return Ok(Found::Name(next));
        }
        next = match step(&resolver, &next).await? {
            Found::Instance(instance) => return Ok(Found::Instance(instance)),
            Found::Name(alias) => alias,
        };
    }
    Err(Error::new(format!(
        "the DNS name `{}` leads to more than {STEPS} other names",
        name.as_str()
    )))
}

/// The TXT record with a connection name, or the CNAME record.
async fn step(resolver: &TokioResolver, name: &DnsName) -> Result<Found, Error> {
    let name = name.as_str();
    // The dot at the end means that the resolver doesn't add the domain of the system.
    let full = format!("{name}.");
    let mut failure = String::from("no TXT record has a connection name");
    match resolver.txt_lookup(full.as_str()).await {
        Ok(answer) => {
            let records = answer.answers().iter();
            let mut texts: Vec<_> = records
                .filter_map(|record| match &record.data {
                    RData::TXT(text) => Some(text.txt_data.concat()),
                    _ => None,
                })
                .collect();
            // The order of the records changes from answer to answer.
            texts.sort();
            let instance = |text: &Vec<u8>| str::from_utf8(text).ok()?.parse().ok();
            if let Some(instance) = texts.iter().find_map(instance) {
                return Ok(Found::Instance(instance));
            }
        }
        Err(error) => failure = error.to_string(),
    }
    let failed = |cause: &str| {
        Error::new(format!(
            "can't find the instance behind the DNS name `{name}`: {failure}; {cause}"
        ))
    };
    let answer = resolver.lookup(full.as_str(), RecordType::CNAME).await;
    let answer = answer.map_err(|error| failed(&error.to_string()))?;
    let alias = answer
        .answers()
        .iter()
        .find_map(|record| match &record.data {
            RData::CNAME(alias) => DnsName::new(&alias.to_ascii()),
            _ => None,
        });
    alias
        .map(Found::Name)
        .ok_or_else(|| failed("no CNAME record"))
}
