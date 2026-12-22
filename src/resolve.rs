//! Which instance a DNS name points to, and what happens when that changes.

use std::{
    str::FromStr,
    sync::{Arc, Weak},
    time::{Duration, SystemTime},
};

use tokio::{sync::watch, time::timeout};

use crate::{
    Error,
    admin::Api,
    auth::Tokens,
    dialer::{Link, Setup},
    instance::InstanceName,
    refresh::{is_recent, repeat},
    tls::normalize,
};

/// The longest time for one lookup.
const LIMIT: Duration = Duration::from_secs(20);
/// The longest time that a failed connection waits to learn whether the name points elsewhere.
const PATIENCE: Duration = Duration::from_secs(5);

/// What the application connects to.
#[derive(Debug)]
pub(crate) enum Address {
    Instance(InstanceName),
    Name(DnsName),
}

impl FromStr for Address {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.contains(':') {
            return text.parse().map(Self::Instance);
        }
        DnsName::new(text).map(Self::Name).ok_or_else(|| {
            Error::new(format!(
                "`{text}` is not a Cloud SQL instance. Write its connection name, which looks like `project:region:instance`, or its DNS name"
            ))
        })
    }
}

/// A DNS name in lower case and without a dot at the end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DnsName(String);

impl DnsName {
    /// `None` when the text isn't a full name with a domain. The name goes into the path of a URL, so
    /// it has only characters that are safe there.
    pub(crate) fn new(text: &str) -> Option<Self> {
        let name = normalize(text);
        let is_label = |label: &str| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        };
        // The last label has a letter, so an IP address isn't a name.
        let (_, last) = name.rsplit_once('.')?;
        let is_name = name.len() <= 253
            && name.split('.').all(is_label)
            && last.starts_with(|c: char| c.is_ascii_alphabetic());
        is_name.then_some(Self(name))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// Only the Admin API works without the feature `dns`.
    pub(crate) fn check_feature(&self) -> Result<(), Error> {
        if cfg!(feature = "dns") || self.region().is_some() {
            return Ok(());
        }
        Err(self.needs_feature())
    }

    fn needs_feature(&self) -> Error {
        Error::new(format!(
            "the DNS name `{}` needs the feature `dns` of the crate `cloud-sqlx`",
            self.0
        ))
    }

    /// The region inside a name that Cloud SQL made for one instance. Its API knows these names. A
    /// `global` name is for a cluster, and only DNS knows where it points.
    pub(crate) fn region(&self) -> Option<&str> {
        let parts: Vec<_> = self.0.split('.').collect();
        match parts[..] {
            [_, _, region, "sql" | "sql-psa" | "sql-psc", "goog"] if region != "global" => {
                Some(region)
            }
            _ => None,
        }
    }
}

/// Finds the instance behind a DNS name.
struct Lookup {
    name: DnsName,
    api: Api,
    tokens: Tokens,
    #[cfg(feature = "dns")]
    server: Option<std::net::SocketAddr>,
}

impl Lookup {
    async fn instance(&self) -> Result<InstanceName, Error> {
        #[cfg(feature = "dns")]
        let name = &match crate::dns::follow(&self.name, self.server).await? {
            crate::dns::Found::Instance(instance) => return Ok(instance),
            crate::dns::Found::Name(name) => name,
        };
        #[cfg(not(feature = "dns"))]
        let name = &self.name;
        let region = name.region().ok_or_else(|| name.needs_feature())?;
        let headers = self.tokens.admin_headers().await?;
        self.api.resolve(&headers, region, name).await
    }
}

/// The instance that a DNS name points to now.
///
/// A timer looks the name up again, and so does a failed connection. An error of the lookup changes
/// nothing: the connections stay with the last known instance.
pub(crate) struct Named(Arc<Shared>);

struct Shared {
    lookup: Lookup,
    setup: Setup,
    state: watch::Sender<State>,
}

#[derive(Default)]
struct State {
    link: Option<Arc<Link>>,
    /// The number of the last lookup that started. The first one is 1.
    started: u64,
    started_at: Option<SystemTime>,
    /// The number of the last lookup that is over, and its error.
    finished: u64,
    failure: Option<Error>,
    /// When a failed connection last asked for a lookup.
    asked_at: Option<SystemTime>,
}

impl State {
    fn is_running(&self) -> bool {
        self.finished < self.started
    }

    /// The lookup that runs now or a new one, and whether it is new.
    fn join(&mut self, now: SystemTime) -> (u64, bool) {
        let is_new = !self.is_running();
        if is_new {
            self.started += 1;
            self.started_at = Some(now);
        }
        (self.started, is_new)
    }

    fn finish(&mut self, lookup: u64, failure: Option<Error>) {
        if self.finished < lookup {
            self.finished = lookup;
            self.failure = failure;
        }
    }
}

impl Named {
    /// Starts the timer. The first lookup starts at once.
    pub(crate) fn new(name: DnsName, setup: Setup) -> Self {
        let shared = Arc::new(Shared {
            lookup: Lookup {
                name,
                api: setup.api(),
                tokens: setup.tokens.clone(),
                #[cfg(feature = "dns")]
                server: setup.environment.dns,
            },
            setup,
            state: watch::Sender::default(),
        });
        // The timer ends with the dialer.
        let weak = Arc::downgrade(&shared);
        let tick = shared.setup.environment.tick;
        shared.setup.runtime.spawn(repeat(tick, move || {
            Weak::upgrade(&weak).inspect(Shared::tick).is_some()
        }));
        Self(shared)
    }

    pub(crate) fn name(&self) -> &DnsName {
        &self.0.lookup.name
    }

    /// The instance for a new connection. It waits for DNS only when no instance is known.
    pub(crate) async fn link(&self) -> Result<Arc<Link>, Error> {
        let shared = &self.0;
        let lookup = shared.step(|state, now| {
            if let Some(link) = &state.link {
                return (Ok(Arc::clone(link)), None);
            }
            let is_known = !state.is_running() && is_recent(state.started_at, now);
            if let Some(error) = state.failure.clone().filter(|_| is_known) {
                return (Err(Some(error)), None);
            }
            let (lookup, is_new) = state.join(now);
            (Err(None), Some((lookup, is_new)))
        });
        match lookup {
            (Ok(link), _) => Ok(link),
            (Err(Some(error)), _) => Err(error),
            (Err(None), lookup) => {
                shared.finished(lookup).await;
                let state = shared.state.borrow();
                let failure = || state.failure.clone().unwrap_or_else(stopped);
                state.link.clone().ok_or_else(failure)
            }
        }
    }

    /// The new instance, if the name doesn't point to the old one any longer.
    pub(crate) async fn moved_from(&self, old: &Arc<Link>) -> Option<Arc<Link>> {
        let shared = &self.0;
        let other = |state: &State| state.link.clone().filter(|link| !Arc::ptr_eq(link, old));
        let (link, lookup) = shared.step(|state, now| {
            let link = other(state);
            let is_enough = !state.is_running() && is_recent(state.asked_at, now);
            if link.is_some() || is_enough || shared.is_settled(state) {
                return (link, None);
            }
            state.asked_at = Some(now);
            (None, Some(state.join(now)))
        });
        if link.is_some() || lookup.is_none() {
            return link;
        }
        let _ = timeout(PATIENCE, shared.finished(lookup)).await;
        other(&shared.state.borrow())
    }

    #[cfg(test)]
    pub(crate) fn tick(&self) {
        self.0.tick();
    }

    /// Waits until this lookup is over.
    #[cfg(all(test, feature = "dns"))]
    pub(crate) async fn finished(&self, lookup: u64) {
        self.0.finished(Some((lookup, false))).await;
    }
}

impl Shared {
    /// Changes the state, and starts the lookup that the change asks for.
    fn step<T>(
        self: &Arc<Self>,
        choose: impl FnOnce(&mut State, SystemTime) -> (T, Option<(u64, bool)>),
    ) -> (T, Option<(u64, bool)>) {
        let now = (self.setup.environment.clock)();
        let mut chosen = None;
        self.state.send_if_modified(|state| {
            chosen = Some(choose(state, now));
            false
        });
        let chosen = chosen.expect("the closure ran");
        if let Some((lookup, true)) = chosen.1 {
            self.spawn(lookup);
        }
        chosen
    }

    fn tick(self: &Arc<Self>) {
        self.step(|state, now| {
            let is_due = !state.is_running() && !self.is_settled(state);
            ((), is_due.then(|| state.join(now)))
        });
    }

    /// A name that Cloud SQL made for one instance never points to another one.
    fn is_settled(&self, state: &State) -> bool {
        state.link.is_some() && self.lookup.name.region().is_some()
    }

    async fn finished(&self, lookup: Option<(u64, bool)>) {
        let Some((lookup, _)) = lookup else { return };
        let mut state = self.state.subscribe();
        let _ = state.wait_for(|state| state.finished >= lookup).await;
    }

    fn spawn(self: &Arc<Self>, lookup: u64) {
        let task = Task {
            shared: Arc::clone(self),
            lookup,
        };
        self.setup.runtime.spawn(async move {
            let shared = &task.shared;
            let found = timeout(LIMIT, shared.lookup.instance())
                .await
                .unwrap_or_else(|_| {
                    let name = shared.lookup.name.as_str();
                    Err(Error::new(format!("the DNS name `{name}` gets no answer")))
                });
            let failure = found.and_then(|instance| shared.point_to(instance)).err();
            shared
                .state
                .send_modify(|state| state.finish(lookup, failure));
        });
    }

    fn point_to(&self, instance: InstanceName) -> Result<(), Error> {
        let old = self.state.borrow().link.clone();
        if old.as_ref().is_some_and(|link| link.name() == &instance) {
            return Ok(());
        }
        let link = self.setup.link(instance, Some(self.lookup.name.clone()))?;
        self.state.send_modify(|state| state.link = Some(link));
        if let Some(old) = old {
            old.close();
        }
        Ok(())
    }
}

/// The task of a lookup. When it ends in any way, no connection waits for it any longer.
struct Task {
    shared: Arc<Shared>,
    lookup: u64,
}

impl Drop for Task {
    fn drop(&mut self) {
        let failure = Some(stopped());
        self.shared
            .state
            .send_modify(|state| state.finish(self.lookup, failure));
    }
}

fn stopped() -> Error {
    Error::new("the DNS lookup stopped, because its tokio runtime ended or it panicked")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_a_connection_name_from_a_dns_name() {
        let parse = |text: &str| text.parse::<Address>();
        assert!(matches!(parse("p:r:i").unwrap(), Address::Instance(_)));
        for text in ["db.example.com", "DB.Example.com.", "_db.my-app.internal"] {
            let Address::Name(name) = parse(text).unwrap() else {
                panic!("`{text}` is a DNS name");
            };
            assert_eq!(name.as_str(), text.trim_end_matches('.').to_lowercase());
        }
        for text in [
            "",
            "instance",
            "10.0.0.1",
            "db..example.com",
            "-db.example.com",
            "db/../x.example.com",
            "db.example.com ",
        ] {
            let error = parse(text).unwrap_err().to_string();
            assert!(error.contains("`project:region:instance`"), "{error}");
        }
    }

    #[test]
    fn knows_the_names_that_cloud_sql_made() {
        let region = |text: &str| DnsName::new(text).unwrap().region().map(str::to_owned);
        for suffix in ["sql", "sql-psa", "sql-psc"] {
            let name = format!("a1b2.c3d4.europe-west1.{suffix}.goog.");
            assert_eq!(region(&name).as_deref(), Some("europe-west1"));
        }
        for name in [
            "a1b2.c3d4.global.sql-psa.goog",
            "a1b2.europe-west1.sql.goog",
            "a1b2.c3d4.europe-west1.sql.example.com",
        ] {
            assert_eq!(region(name), None);
        }
    }
}
