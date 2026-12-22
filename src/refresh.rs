//! The state that every connection needs: the client certificate and the address of the instance.
//!
//! A timer and the connections themselves renew it. One refresh runs at a time, in its own task, so a
//! connection that gives up doesn't stop the refresh for the others.

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use tokio::{
    runtime::Handle,
    sync::watch,
    time::{MissedTickBehavior, interval, timeout},
};

use crate::{
    Error,
    admin::Admin,
    auth::Tokens,
    key::ClientKey,
    tls::{Certificate, Server},
};

/// The refresh starts this long before the end. Earlier is useless, because the metadata server
/// gives the old token until then.
const EARLY: Duration = Duration::from_mins(4);
/// With less time left, a connection waits for the refresh.
const LATE: Duration = Duration::from_secs(30);
/// How often the timer looks at the clock.
pub(crate) const TICK: Duration = Duration::from_secs(30);
/// The shortest time between two refreshes that connections ask for, so a database that is down
/// doesn't flood the Admin API.
const PAUSE: Duration = Duration::from_secs(30);
/// The longest time for one refresh.
const LIMIT: Duration = Duration::from_mins(1);
/// How long a token lives when tokeninfo doesn't tell, and when the next refresh starts then. The
/// metadata server never gives a token that ends sooner.
const UNKNOWN_LIFE: Duration = Duration::from_mins(4);
const UNKNOWN_REFRESH: Duration = Duration::from_mins(3);

pub(crate) type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// The source of a refresh.
pub(crate) struct Source {
    pub(crate) tokens: Tokens,
    pub(crate) admin: Admin,
    pub(crate) key: ClientKey,
    pub(crate) clock: Clock,
}

/// What one connection needs.
#[derive(Clone)]
pub(crate) struct Access {
    pub(crate) server: Arc<Server>,
    pub(crate) certificate: Arc<Certificate>,
    /// The refresh that made the certificate.
    refresh: u64,
}

pub(crate) struct Refresher(Arc<Shared>);

struct Shared {
    source: Source,
    state: watch::Sender<State>,
    runtime: Handle,
}

#[derive(Default)]
struct State {
    /// The number of the last refresh that started. The first one is 1.
    started: u64,
    /// When it started.
    started_at: Option<SystemTime>,
    /// The number of the last refresh that is over, and its error.
    finished: u64,
    failure: Option<Error>,
    /// When a failed connection last asked for a refresh.
    forced_at: Option<SystemTime>,
    /// The last good values, each with the refresh that it comes from.
    certificate: Option<(u64, Arc<Certificate>)>,
    server: Option<(u64, Arc<Server>)>,
    /// When the certificate or the token inside it ends.
    end: Option<SystemTime>,
    refresh_at: Option<SystemTime>,
}

/// What a connection does next.
enum Step {
    Use(Access),
    Wait(u64),
    Fail(Error),
}

impl State {
    fn access(&self) -> Option<Access> {
        let (refresh, certificate) = self.certificate.as_ref()?;
        let (_, server) = self.server.as_ref()?;
        Some(Access {
            server: Arc::clone(server),
            certificate: Arc::clone(certificate),
            refresh: *refresh,
        })
    }

    /// The access, when its certificate lives longer than this.
    fn access_for(&self, time: Duration, now: SystemTime) -> Option<Access> {
        let left = self.end?.duration_since(now).ok()?;
        self.access().filter(|_| left > time)
    }

    fn is_running(&self) -> bool {
        self.finished < self.started
    }

    fn is_due(&self, now: SystemTime) -> bool {
        self.access().is_none() || self.refresh_at.is_none_or(|at| at <= now)
    }

    fn start(&mut self, now: SystemTime) -> u64 {
        self.started += 1;
        self.started_at = Some(now);
        self.started
    }

    /// The step of a new connection, and the refresh to start with it.
    fn connect(&mut self, now: SystemTime) -> (Step, Option<u64>) {
        let running = self.is_running();
        let paused = is_recent(self.started_at, now);
        if let Some(access) = self.access_for(LATE, now) {
            let refresh = (self.is_due(now) && !running && !paused).then(|| self.start(now));
            return (Step::Use(access), refresh);
        }
        if running {
            return (Step::Wait(self.started), None);
        }
        if let Some(error) = self.failure.clone().filter(|_| paused) {
            let access = self.access_for(Duration::ZERO, now);
            return (access.map_or(Step::Fail(error), Step::Use), None);
        }
        let refresh = self.start(now);
        (Step::Wait(refresh), Some(refresh))
    }

    /// The step after a connection with the access of this refresh failed. `None` means that another
    /// refresh wouldn't help.
    fn reconnect(&mut self, failed: u64, now: SystemTime) -> (Option<Step>, Option<u64>) {
        if let Some(access) = self.access_from(failed + 1, true) {
            return (Some(Step::Use(access)), None);
        }
        if self.is_running() {
            return (Some(Step::Wait(self.started)), None);
        }
        if is_recent(self.forced_at, now) {
            return (None, None);
        }
        self.forced_at = Some(now);
        let refresh = self.start(now);
        (Some(Step::Wait(refresh)), Some(refresh))
    }

    /// The access from this refresh or a later one. Without `everything`, an older address is enough.
    fn access_from(&self, refresh: u64, everything: bool) -> Option<Access> {
        let (server_from, _) = self.server.as_ref()?;
        self.access()
            .filter(|access| access.refresh >= refresh && (!everything || *server_from >= refresh))
    }

    /// The result of a refresh, once it is known.
    fn result(&self, refresh: u64, everything: bool) -> Option<Result<Access, Error>> {
        if let Some(access) = self.access_from(refresh, everything) {
            return Some(Ok(access));
        }
        let over = self.finished >= refresh;
        over.then(|| Err(self.failure.clone().unwrap_or_else(stopped)))
    }

    fn finish(&mut self, refresh: u64, failure: Option<Error>) {
        if self.finished < refresh {
            self.finished = refresh;
            self.failure = failure;
        }
    }

    fn set_end(&mut self, refresh: u64, token_end: Option<SystemTime>, now: SystemTime) {
        let Some((from, certificate)) = &self.certificate else {
            return;
        };
        if *from != refresh {
            return;
        }
        let not_after = certificate.not_after;
        let (end, refresh_at) = match token_end {
            Some(token_end) => {
                let end = token_end.min(not_after);
                (end, end - EARLY)
            }
            None => (
                not_after.min(now + UNKNOWN_LIFE),
                (not_after - EARLY).min(now + UNKNOWN_REFRESH),
            ),
        };
        self.end = Some(end);
        self.refresh_at = Some(refresh_at);
    }
}

/// Whether it is less than a pause ago. A time in the future means that the clock was set back.
fn is_recent(time: Option<SystemTime>, now: SystemTime) -> bool {
    time.and_then(|time| now.duration_since(time).ok())
        .is_some_and(|passed| passed < PAUSE)
}

impl Refresher {
    /// Starts the timer. The first refresh starts at once.
    pub(crate) fn new(source: Source, tick: Duration, runtime: Handle) -> Self {
        let shared = Arc::new(Shared {
            source,
            state: watch::Sender::new(State::default()),
            runtime,
        });
        // The timer ends with the dialer.
        let weak = Arc::downgrade(&shared);
        shared.runtime.spawn(repeat(tick, move || {
            weak.upgrade().inspect(Shared::tick).is_some()
        }));
        Self(shared)
    }

    pub(crate) fn key(&self) -> &ClientKey {
        &self.0.source.key
    }

    /// The access for a new connection. It waits only when less than 30 seconds are left.
    pub(crate) async fn access(&self) -> Result<Access, Error> {
        match self.0.step(State::connect) {
            Step::Use(access) => Ok(access),
            Step::Fail(error) => Err(error),
            Step::Wait(refresh) => match self.0.wait(refresh, false).await {
                Ok(access) => Ok(access),
                // The old certificate can still have a few seconds.
                Err(error) => {
                    let now = (self.0.source.clock)();
                    let state = self.0.state.borrow();
                    state.access_for(Duration::ZERO, now).ok_or(error)
                }
            },
        }
    }

    /// A new access after a connection with this one failed. `None` means that such a refresh ran a
    /// moment ago, so this access is still the best one.
    pub(crate) async fn renew(&self, failed: &Access) -> Option<Result<Access, Error>> {
        match self
            .0
            .step(|state, now| state.reconnect(failed.refresh, now))?
        {
            Step::Use(access) => Some(Ok(access)),
            Step::Fail(error) => Some(Err(error)),
            Step::Wait(refresh) => Some(self.0.wait(refresh, true).await),
        }
    }
}

impl Shared {
    /// Changes the state, and starts the refresh that the change asks for.
    fn step<T>(
        self: &Arc<Self>,
        choose: impl FnOnce(&mut State, SystemTime) -> (T, Option<u64>),
    ) -> T {
        let now = (self.source.clock)();
        let mut chosen = None;
        self.state.send_if_modified(|state| {
            chosen = Some(choose(state, now));
            false
        });
        let (step, refresh) = chosen.expect("the closure ran");
        if let Some(refresh) = refresh {
            self.spawn(refresh);
        }
        step
    }

    /// Looks at the wall clock, so a refresh starts soon after a pause of the process.
    fn tick(self: &Arc<Self>) {
        self.step(|state, now| {
            let due = !state.is_running() && state.is_due(now);
            ((), due.then(|| state.start(now)))
        });
    }

    async fn wait(&self, refresh: u64, everything: bool) -> Result<Access, Error> {
        let mut state = self.state.subscribe();
        loop {
            let result = state.borrow_and_update().result(refresh, everything);
            if let Some(result) = result {
                return result;
            }
            if state.changed().await.is_err() {
                return Err(stopped());
            }
        }
    }

    fn spawn(self: &Arc<Self>, refresh: u64) {
        let task = Task {
            shared: Arc::clone(self),
            refresh,
        };
        self.runtime.spawn(async move {
            let shared = &task.shared;
            if timeout(LIMIT, shared.refresh(refresh)).await.is_err() {
                shared.finish(
                    refresh,
                    Some(Error::new("the refresh took more than a minute")),
                );
            }
        });
    }

    async fn refresh(&self, refresh: u64) {
        let Source {
            tokens, admin, key, ..
        } = &self.source;
        let (headers, login) = match tokio::try_join!(tokens.admin_headers(), tokens.login_token())
        {
            Ok(both) => both,
            Err(error) => return self.finish(refresh, Some(error)),
        };
        let now = (self.source.clock)();
        let server = async {
            let server = Arc::new(admin.server(&headers).await?);
            self.state
                .send_modify(|state| state.server = Some((refresh, server)));
            Ok(())
        };
        let certificate = async {
            let made = admin.certificate(&headers, key.public_pem(), &login);
            let certificate = Arc::new(made.await?);
            self.state.send_modify(|state| {
                state.certificate = Some((refresh, certificate));
                state.set_end(refresh, None, now);
            });
            Ok(())
        };
        // A connection waits for the certificate and not for the end of the token.
        let parts = async {
            let (certificate, server) = tokio::join!(certificate, server);
            self.finish(refresh, certificate.and(server).err());
        };
        let (end, ()) = tokio::join!(tokens.end_of(&login, now), parts);
        self.state
            .send_modify(|state| state.set_end(refresh, end, now));
    }

    fn finish(&self, refresh: u64, failure: Option<Error>) {
        self.state
            .send_modify(|state| state.finish(refresh, failure));
    }
}

/// The task of a refresh. When it ends in any way, no connection waits for it any longer.
struct Task {
    shared: Arc<Shared>,
    refresh: u64,
}

impl Drop for Task {
    fn drop(&mut self) {
        self.shared.finish(self.refresh, Some(stopped()));
    }
}

fn stopped() -> Error {
    Error::new("the refresh stopped, because its tokio runtime ended or it panicked")
}

/// Calls the action now and after every period, until it returns `false`.
async fn repeat(period: Duration, mut action: impl FnMut() -> bool) {
    let mut ticks = interval(period);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        if !action() {
            return;
        }
    }
}

#[cfg(test)]
impl Refresher {
    /// The number of the refreshes that started.
    pub(crate) fn started(&self) -> u64 {
        self.0.state.borrow().started
    }

    /// Does what the timer does.
    pub(crate) fn tick(&self) {
        self.0.tick();
    }

    /// Waits until this refresh is over.
    pub(crate) async fn finished(&self, refresh: u64) {
        let mut state = self.0.state.subscribe();
        let _ = state.wait_for(|state| state.finished >= refresh).await;
    }

    /// Waits until this refresh is over and the certificate ends at this time.
    pub(crate) async fn settled(&self, refresh: u64, end: SystemTime) {
        let mut state = self.0.state.subscribe();
        let _ = state
            .wait_for(|state| state.finished >= refresh && state.end == Some(end))
            .await;
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::Instant;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn repeats_until_the_action_ends() {
        let start = Instant::now();
        let mut times = Vec::new();
        repeat(TICK, || {
            times.push(start.elapsed());
            times.len() < 3
        })
        .await;
        assert_eq!(times, [Duration::ZERO, TICK, 2 * TICK]);
    }
}
