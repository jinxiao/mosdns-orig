mod parallel;
use crate::logging::{
    Level,
    query::{Context, Label},
};
use crate::{
    cache::{Cache, Ticket},
    config::{Action, Listener, Rule},
    forward::Forward,
    marks::Marks,
    wire::Query,
};
use serde_json::json;
use std::{
    ops::ControlFlow::{self, Break, Continue},
    sync::Arc,
    time::Duration,
};
use tokio::time::Instant;

enum After {
    Metrics(crate::metrics::Timer),
    Summary(Arc<Label>, Arc<str>),
    Edns(Arc<crate::edns::Rule>),
    Remember(Arc<crate::selector::Selector>),
    Restore(Option<Arc<Query<'static>>>),
    Cache(Store),
    Reverse(Arc<crate::reverse::Reverse>),
}

struct Store {
    partition: crate::edns::Partition,
    cache: Arc<Cache>,
    when: usize,
    ticket: Option<Arc<Ticket>>,
}

// A call resumes at the next rule. Each sequence commits its own caches
// on return, before its caller can replace the answer.
struct Frame {
    delegated: bool,
    rules: Arc<Vec<Rule>>,
    next: usize,
    after: Vec<After>,
    // Jump targets share the caller's cache scope. Only a $tag call
    // establishes an independent frame.
    jumps: Vec<(Arc<Vec<Rule>>, usize)>,
}

impl Frame {
    fn ends_on_hit(&self) -> bool {
        match self.rules.get(self.next) {
            Some(rule) => rule.accepts_hit(),
            // A jump resumes the same cache scope, a caller does not.
            None => self.jumps.is_empty(),
        }
    }

    fn remaining(&self) -> Self {
        Self {
            delegated: false,
            rules: self.rules.clone(),
            next: self.next,
            jumps: self.jumps.clone(),
            after: Vec::new(),
        }
    }

    fn new(rules: &Arc<Vec<Rule>>) -> Self {
        Self {
            delegated: false,
            rules: rules.clone(),
            next: 0,
            after: Vec::new(),
            jumps: Vec::new(),
        }
    }
}

enum Pending {
    Netfilter(crate::netfilter::Update),
    Prefer(Arc<crate::selector::Selector>),
    Fallback(Arc<crate::config::Fallback>),
    CnameFollow(Arc<crate::cname::Follow>),
    Forward(Arc<Forward>),
    Sleep(Duration),
}

struct Request {
    log: Option<Box<Context>>,
    failure: &'static str,
    edns: crate::edns::State,
    forks: Option<Arc<std::sync::atomic::AtomicUsize>>,
    aliases: crate::redirect::Aliases,
    current: Option<Arc<Query<'static>>>,
    frame: Frame,
    callers: Vec<Frame>,
    fuel: usize,
    answer: Option<Vec<u8>>,
    spellings: Option<Arc<crate::zone::Spellings>>,
    cacheable: bool,
    generation: usize,
    marks: Marks,
}

impl Request {
    fn set_answer(&mut self, mut answer: Vec<u8>) {
        // Go sets RA at the entry boundary. Debug actions and cache inserts
        // see the original local answer, just as they see upstream flags.
        answer[3] &= !128;
        if let Some(log) = &mut self.log {
            log.source = None;
        }
        self.install(answer);
    }

    fn install(&mut self, answer: Vec<u8>) {
        self.spellings = None;
        self.edns.set_upstream(None);
        self.answer = Some(answer);
        self.aliases = Default::default();
        self.cacheable = true;
        self.generation += 1;
    }

    fn refresh(
        &self,
        listener: &Arc<Listener>,
        q: &Query,
        cache: &Arc<Cache>,
        ticket: Arc<Ticket>,
        partition: crate::edns::Partition,
    ) {
        static UPDATES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(256);
        let Ok(slot) = UPDATES.try_acquire() else {
            return;
        };
        // Resume at the rule after this cache, before installing the stale
        // answer. Jumps continue, but a $tag caller is outside this scope.
        let request = Request {
            log: self.log.clone(),
            failure: self.failure,
            edns: self.edns.clone(),
            forks: self.forks.clone(),
            aliases: self.aliases.clone(),
            current: None,
            frame: Frame {
                after: vec![After::Cache(Store {
                    cache: cache.clone(),
                    partition,
                    when: 0,
                    ticket: Some(ticket),
                })],
                ..self.frame.remaining()
            },
            callers: Vec::new(),
            fuel: self.fuel,
            marks: self.marks.clone(),
            answer: self.answer.clone(),
            spellings: self.spellings.clone(),
            generation: self.generation,
            cacheable: self.cacheable,
        };
        let listener = listener.clone();
        let q = q.clone().into_owned();
        tokio::spawn(async move {
            let _slot = slot;
            let deadline = Instant::now() + Duration::from_secs(5);
            if let Continue(future) = drive(&listener, q, request, true, deadline) {
                future.await;
            }
        });
    }

    // Run until completion or the next network operation. Never replay a
    // prefix after a cache miss: it may already have changed the answer.
    fn advance(
        &mut self,
        listener: &Arc<Listener>,
        original: &Query,
    ) -> ControlFlow<Result<(), ()>, Pending> {
        loop {
            let q = self.current.as_deref().unwrap_or(original);
            if let Some(rule) = self.frame.rules.get(self.frame.next) {
                if self.fuel == 0 {
                    return Break(Err(()));
                }
                self.fuel -= 1;
                self.frame.next += 1;
                let failed =
                    rule.failed_match(q, self.answer.as_deref(), &self.marks, &self.aliases);
                if let Some(trace) = self.trace() {
                    trace.rule(
                        &rule.label,
                        if failed.is_some() { "skip" } else { "match" },
                        failed,
                    );
                }
                if failed.is_some() {
                    continue;
                }
                match &rule.action {
                    // Isolate non-QUERY opcodes and ordinary additional RRs.
                    // Do not issue address-family probes on their behalf.
                    Action::Netfilter(_) | Action::Reverse(_) | Action::Prefer(_)
                        if !q.uses_address_state() =>
                    {
                        continue;
                    }
                    Action::Netfilter(sets) => {
                        if let Some(update) = self.answer.as_deref().and_then(|a| sets.prepare(a)) {
                            return Continue(Pending::Netfilter(update));
                        }
                        continue;
                    }
                    Action::Metrics(m) => {
                        self.frame.after.push(After::Metrics(m.start()));
                        continue;
                    }
                    Action::Trace => {
                        if let Some(log) = &mut self.log {
                            log.enable(&rule.label, q);
                        }
                        continue;
                    }
                    Action::Summary(title) => {
                        if self.log.is_some() && listener.logger.enabled(Level::Info) {
                            self.frame
                                .after
                                .push(After::Summary(rule.label.clone(), title.clone()));
                        }
                        continue;
                    }
                    Action::Debug(title) => {
                        if let Some(log) = &self.log
                            && listener.logger.enabled(Level::Info)
                        {
                            log.debug(
                                &rule.label,
                                title,
                                q,
                                &q.debug_packet(self.edns.outgoing()),
                                self.answer.as_deref(),
                                self.spellings.as_deref(),
                            );
                        }
                        continue;
                    }
                    Action::Accept => (),
                    Action::Return => {
                        if let Some((rules, next)) = self.frame.jumps.pop() {
                            self.frame.rules = rules;
                            self.frame.next = next;
                            continue;
                        }
                    }
                    Action::Jump(chain) | Action::Goto(chain) => {
                        if matches!(rule.action, Action::Jump(_)) {
                            self.frame
                                .jumps
                                .push((self.frame.rules.clone(), self.frame.next));
                        } else {
                            self.frame.jumps.clear();
                        }
                        self.frame.rules = chain.clone();
                        self.frame.next = 0;
                        continue;
                    }
                    Action::Mark(values) => {
                        self.marks.add(values);
                        continue;
                    }
                    Action::DropResponse => {
                        self.spellings = None;
                        self.edns.set_upstream(None);
                        self.answer = None;
                        continue;
                    }
                    Action::Ttl(ttl) => {
                        if let Some(wire) = &mut self.answer {
                            ttl.apply(wire);
                        }
                        continue;
                    }
                    Action::Reject(code) => self.set_answer(q.error(*code)),
                    Action::Local(ips) => {
                        if let Some(reply) = q.local(ips) {
                            self.set_answer(reply);
                        }
                        continue;
                    }
                    Action::Redirect(redirect) => {
                        if let Some(target) = redirect.target(q) {
                            let Some(mut next) = q.renamed(&target.name) else {
                                return Break(Err(()));
                            };
                            next.spelling = target.spelling.clone();
                            let previous = self.current.replace(Arc::new(next));
                            self.frame.after.push(After::Restore(previous));
                        }
                        continue;
                    }
                    Action::Reverse(reverse) => {
                        if let Some(reply) = reverse.ptr(q) {
                            self.set_answer(reply);
                        } else {
                            self.frame.after.push(After::Reverse(reverse.clone()));
                            continue;
                        }
                    }
                    Action::Edns(rule) => {
                        match self.edns.enter(q, rule) {
                            None => return Break(Err(())),
                            Some(true) => self.frame.after.push(After::Edns(rule.clone())),
                            Some(false) => (),
                        }
                        continue;
                    }
                    Action::NoCache => {
                        self.cacheable = false;
                        continue;
                    }
                    Action::Cache(cache, mode) => {
                        let partition = self.edns.partition();
                        if *mode == crate::config::CacheMode::WriteOnly {
                            let stored = if let Some(partition) = partition {
                                if let Some(answer) = &self.answer {
                                    if self.cacheable {
                                        cache.store(
                                            q,
                                            answer,
                                            None,
                                            partition,
                                            self.edns.upstream(),
                                            self.spellings.as_ref(),
                                        );
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    self.frame.after.push(After::Cache(Store {
                                        cache: cache.clone(),
                                        partition,
                                        when: 0,
                                        ticket: None,
                                    }));
                                    true
                                }
                            } else {
                                false
                            };
                            if let Some(trace) = self.trace() {
                                trace.event(
                                    "trace cache",
                                    json!({
                                        "cache": rule.label.plugin(),
                                        "result": if stored { "write" } else { "skip" },
                                    }),
                                );
                            }
                            continue;
                        }
                        let hit = read_cache(cache, q, partition);
                        if let Some(trace) = self.trace() {
                            let result = match &hit {
                                Some(hit) if hit.stale => "lazy_hit",
                                Some(_) => "hit",
                                None if partition
                                    .is_none_or(|p| q.cache_key(&mut [0; 278], p).is_none()) =>
                                {
                                    "skip"
                                }
                                None => "miss",
                            };
                            trace.event(
                                "trace cache",
                                json!({"cache":rule.label.plugin(),"result":result}),
                            );
                        }
                        let Some(partition) = partition else {
                            continue;
                        };
                        // ReadOnly never registers deferred writeback. For ReadWrite,
                        // skip allocating a callback when a hit ends this frame.
                        if *mode == crate::config::CacheMode::ReadWrite
                            && (hit.is_none() || !self.frame.ends_on_hit())
                        {
                            // A miss may already have an answer at entry.
                            let when = if hit.is_some() {
                                self.generation + 1
                            } else {
                                0
                            };
                            self.frame.after.push(After::Cache(Store {
                                cache: cache.clone(),
                                partition,
                                when,
                                ticket: None,
                            }));
                        }
                        if let Some(hit) = hit {
                            if let Some(ticket) = hit.refresh {
                                self.refresh(listener, q, cache, ticket, partition);
                            }
                            if let Some(log) = &mut self.log
                                && log.trace.as_ref().is_some_and(|t| t.recording())
                            {
                                let kind = if hit.stale { "lazy_cache" } else { "cache" };
                                log.source = Some(Box::new(
                                    json!({"kind":kind,"plugin":rule.label.plugin()}),
                                ));
                            }
                            self.install(hit.data);
                            self.spellings = hit.spellings;
                            self.edns.set_upstream(hit.scope);
                        }
                        continue;
                    }
                    Action::Call(chain) => {
                        if self.callers.len() == 31 {
                            return Break(Err(()));
                        }
                        let child = Frame::new(chain);
                        self.callers.push(std::mem::replace(&mut self.frame, child));
                        continue;
                    }
                    Action::Arbitrary(zone) => {
                        if let Some((reply, spellings)) = zone.answer(q) {
                            self.set_answer(reply);
                            self.spellings = spellings;
                        }
                        continue;
                    }
                    Action::Hosts(hosts) => {
                        if let Some(reply) = hosts.answer(q) {
                            self.set_answer(reply);
                        }
                        continue;
                    }
                    Action::Prefer(selector) => {
                        if !matches!(q.qtype(), 1 | 28) {
                            continue;
                        }
                        if q.qtype() == selector.preferred {
                            self.frame.after.push(After::Remember(selector.clone()));
                            continue;
                        }
                        if !selector.known(q) {
                            return Continue(Pending::Prefer(selector.clone()));
                        }
                        self.set_answer(q.blocked());
                    }
                    Action::Fallback(f) => return Continue(Pending::Fallback(f.clone())),
                    Action::CnameFollow(f) => {
                        if q.uses_address_state()
                            && !matches!(q.qtype(), 5 | 255)
                            && self
                                .answer
                                .as_deref()
                                .is_some_and(|a| crate::records::has_type(a, 5))
                        {
                            return Continue(Pending::CnameFollow(f.clone()));
                        }
                        continue;
                    }
                    Action::Sleep(Duration::ZERO) => continue,
                    Action::Sleep(delay) => return Continue(Pending::Sleep(*delay)),
                    Action::Forward(up) => return Continue(Pending::Forward(up.clone())),
                }
            } else if let Some((rules, next)) = self.frame.jumps.pop() {
                self.frame.rules = rules;
                self.frame.next = next;
                continue;
            }
            while let Some(action) = self.frame.after.pop() {
                let q = self.current.as_deref().unwrap_or(original);
                match action {
                    After::Metrics(timer) => timer.finish(false, self.answer.is_some()),
                    After::Summary(label, title) => {
                        if let Some(log) = &self.log {
                            log.emit_summary(
                                &label.logger,
                                &title,
                                q,
                                self.answer.as_deref(),
                                None,
                            );
                        }
                    }
                    After::Edns(rule) => {
                        if self.edns.leave(&rule).is_none() {
                            return Break(Err(()));
                        }
                    }
                    After::Remember(selector) => {
                        if selector.present(self.answer.as_deref()) {
                            selector.remember(q);
                        }
                    }
                    After::Restore(previous) => {
                        if let Some(answer) = &mut self.answer {
                            let before = previous.as_deref().unwrap_or(original);
                            let Some(restored) = crate::redirect::restore(
                                answer,
                                before,
                                q,
                                self.spellings.as_deref(),
                            ) else {
                                return Break(Err(()));
                            };
                            *answer = restored;
                            self.aliases.prepend(q.spelling.as_ref());
                            self.cacheable &= q.spelling.is_none();
                        }
                        self.current = previous;
                    }
                    After::Cache(store) => {
                        if self.cacheable
                            && self.edns.partition() == Some(store.partition)
                            && self.generation > store.when
                            && let Some(answer) = &self.answer
                        {
                            store.cache.store(
                                q,
                                answer,
                                store.ticket.as_ref(),
                                store.partition,
                                self.edns.upstream(),
                                self.spellings.as_ref(),
                            );
                        }
                    }
                    After::Reverse(reverse) => {
                        if let Some(answer) = &mut self.answer {
                            reverse.save(q, answer);
                        }
                    }
                }
            }
            let Some(parent) = self.callers.pop() else {
                return Break(Ok(()));
            };
            self.frame = parent;
        }
    }
}

pub fn resolve(
    listener: &Arc<Listener>,
    query: Query<'_>,
) -> ControlFlow<Vec<u8>, impl Future<Output = Vec<u8>> + Send + use<>> {
    resolve_at(listener, query, &listener.entry)
}

pub fn resolve_at(
    listener: &Arc<Listener>,
    query: Query<'_>,
    rules: &Arc<Vec<Rule>>,
) -> ControlFlow<Vec<u8>, impl Future<Output = Vec<u8>> + Send + use<>> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let req = if let Some(cache) = crate::config::entry_cache(rules) {
        let partition = crate::edns::Partition::default();
        let hit = read_cache(cache, &query, Some(partition));
        // At the entry boundary there are no prior actions, EDNS handlers
        // or pending callbacks. A fresh hit only needs the transport flags.
        if let Some(hit) = hit {
            if let Some(ticket) = hit.refresh {
                after_entry_cache(listener, rules)
                    .refresh(listener, &query, cache, ticket, partition);
            }
            let packet = query
                .finish_with_options(hit.data, &[], hit.spellings.as_deref())
                .unwrap_or_else(|err| pack_failure(listener, &query, None, deadline, err));
            return Break(packet);
        }
        // Resume *after* the lookup. Repeating it can double-count metrics
        // or race a concurrent insertion.
        let mut req = after_entry_cache(listener, rules);
        req.frame.after.push(After::Cache(Store {
            cache: cache.clone(),
            partition,
            when: 0,
            ticket: None,
        }));
        req
    } else {
        request(listener, rules)
    };
    drive(listener, query, req, false, deadline)
}

// Transports drop an unencodable response. Keep diagnostics at the
// entry boundary so cache hits and full rule execution report it once.
#[cold]
fn pack_failure(
    listener: &Listener,
    q: &Query,
    log: Option<&Context>,
    deadline: Instant,
    error: crate::wire::PackError,
) -> Vec<u8> {
    listener.logger.event(
        Level::Error,
        &listener.tag,
        "internal err: failed to pack resp msg",
        || {
            let fresh;
            let context = match log {
                Some(log) => log,
                None => {
                    fresh = Context::new(&listener.logger, deadline - Duration::from_secs(5));
                    &fresh
                }
            };
            let mut fields = context.summary(q, None, Some(error.reason));
            fields["rcode"] = json!(error.rcode);
            fields
        },
    );
    Vec::new()
}

fn read_cache(
    cache: &Cache,
    q: &Query,
    partition: Option<crate::edns::Partition>,
) -> Option<crate::cache::Hit> {
    let hit = partition.and_then(|p| cache.lookup(q, p));
    if let Some(stats) = &cache.stats {
        stats.record(hit.as_ref());
    }
    hit
}

fn after_entry_cache(listener: &Listener, rules: &Arc<Vec<Rule>>) -> Request {
    let mut req = request(listener, rules);
    req.frame.next = 1;
    req.fuel -= 1;
    req
}

fn request(listener: &Listener, rules: &Arc<Vec<Rule>>) -> Request {
    Request {
        log: (crate::config::logs_queries(rules) && listener.logger.enabled(Level::Info))
            .then(|| Box::new(Context::new(&listener.logger, Instant::now()))),
        failure: "query execution failed",
        edns: Default::default(),
        forks: None,
        aliases: Default::default(),
        current: None,
        frame: Frame::new(rules),
        callers: Vec::new(),
        fuel: 65536,
        answer: None,
        spellings: None,
        generation: 0,
        cacheable: true,
        marks: Marks::default(),
    }
}

pub async fn diagnose(
    listener: &Arc<Listener>,
    q: Query<'_>,
    rules: &Arc<Vec<Rule>>,
    recorder: Arc<crate::status::Recorder>,
) -> (Vec<u8>, serde_json::Value) {
    let start = Instant::now();
    let deadline = start + Duration::from_secs(5);
    let mut req = request(listener, rules);
    req.log
        .get_or_insert_with(|| Box::new(Context::new(&listener.logger, start)))
        .record(recorder);
    let q = Arc::new(q.into_owned());
    let result = match req.advance(listener, &q) {
        Break(result) => result,
        Continue(pending) => {
            let mut guard = PermitGuard {
                listener: listener.clone(),
                held: false,
            };
            req.resume(&mut guard, &q, pending, deadline, false).await
        }
    };
    if result.is_err() {
        req.failed(&q, deadline);
        return (q.error(2), json!({"kind":"entry"}));
    }
    match req.answer {
        None => (q.error(5), json!({"kind":"entry"})),
        Some(answer) => (
            q.finish_diagnostic(answer, req.spellings.as_deref()),
            req.log
                .and_then(|l| l.source)
                .map_or_else(|| json!({"kind":"local"}), |s| *s),
        ),
    }
}

struct PermitGuard {
    listener: Arc<Listener>,
    held: bool,
}

impl PermitGuard {
    fn acquire(&mut self, background: bool) -> Result<(), ()> {
        if !background && !self.held {
            let permit = self.listener.permits.try_acquire().map_err(|_| ())?;
            permit.forget();
            self.held = true;
        }
        Ok(())
    }

    fn release(&mut self) {
        if self.held {
            self.held = false;
            self.listener.permits.add_permits(1);
        }
    }
}

impl Drop for PermitGuard {
    fn drop(&mut self) {
        self.release();
    }
}

fn drive(
    listener: &Arc<Listener>,
    query: Query<'_>,
    mut req: Request,
    background: bool,
    deadline: Instant,
) -> ControlFlow<Vec<u8>, impl Future<Output = Vec<u8>> + Send + use<>> {
    let pending = match req.advance(listener, &query) {
        Break(result) => return Break(req.finish(listener, &query, result, background, deadline)),
        Continue(pending) => pending,
    };
    if !background {
        let Ok(permit) = listener.permits.try_acquire() else {
            return Break(req.finish(listener, &query, Err(()), background, deadline));
        };
        permit.forget();
    }
    // Only suspended queries outlive the receive buffer and need a task and a permit.
    let mut guard = PermitGuard {
        listener: listener.clone(),
        held: !background,
    };
    let q = Arc::new(query.into_owned());
    Continue(async move {
        let result = req
            .resume(&mut guard, &q, pending, deadline, background)
            .await;
        req.finish(&guard.listener, &q, result, background, deadline)
    })
}

impl Request {
    // A branch which ran out of rules without an answer must remain
    // distinguishable from one which explicitly replied REFUSED.
    fn trace(&self) -> Option<&crate::logging::query::Trace> {
        self.log.as_ref()?.trace.as_deref()
    }

    // Errors bypass cache writes but every enclosing summary still runs,
    // restoring the proper question as each redirect scope is exited.
    fn failed(&mut self, original: &Query, deadline: Instant) {
        if Instant::now() >= deadline {
            self.failure = "context deadline exceeded";
        }

        for frame in std::iter::once(&mut self.frame).chain(self.callers.iter_mut().rev()) {
            if !frame.delegated
                && let Some(trace) = self.log.as_ref().and_then(|log| log.trace.as_ref())
                && let Some(rule) = frame.next.checked_sub(1).and_then(|i| frame.rules.get(i))
                && matches!(
                    rule.action,
                    Action::Call(_)
                        | Action::Forward(_)
                        | Action::Fallback(_)
                        | Action::CnameFollow(_)
                        | Action::Sleep(_)
                        | Action::Netfilter(_)
                )
            {
                trace.rule(&rule.label, "error", None);
            }
            for after in frame.after.drain(..).rev() {
                match after {
                    After::Metrics(timer) => timer.finish(true, self.answer.is_some()),
                    After::Summary(label, title) => {
                        let Some(log) = &self.log else { continue };
                        let q = self.current.as_deref().unwrap_or(original);
                        log.emit_summary(
                            &label.logger,
                            &title,
                            q,
                            self.answer.as_deref(),
                            Some(self.failure),
                        );
                    }
                    After::Restore(prev) => self.current = prev,
                    _ => (),
                }
            }
        }
    }

    fn finish(
        mut self,
        listener: &Listener,
        q: &Query,
        result: Result<(), ()>,
        background: bool,
        deadline: Instant,
    ) -> Vec<u8> {
        if result.is_err() {
            self.failed(q, deadline);
            if !background {
                listener
                    .logger
                    .event(Level::Warn, &listener.tag, "entry err", || {
                        self.log
                            .get_or_insert_with(|| {
                                Box::new(Context::new(
                                    &listener.logger,
                                    deadline - Duration::from_secs(5),
                                ))
                            })
                            .summary(q, self.answer.as_deref(), Some(self.failure))
                    });
            }
        }
        if !background
            && let Some(log) = &self.log
            && let Some(trace) = &log.trace
        {
            let code = if result.is_err() {
                2
            } else {
                self.answer.as_deref().map_or(5, crate::records::rcode)
            };
            trace.event(
                "trace result",
                json!({"rcode":code, "elapsed": log.logger.elapsed(log.since.elapsed())}),
            );
        }
        match result {
            Ok(()) => q
                .finish_with_options(
                    self.answer.unwrap_or_else(|| q.error(5)),
                    self.edns.response(),
                    self.spellings.as_deref(),
                )
                .unwrap_or_else(|err| {
                    if background {
                        Vec::new()
                    } else {
                        pack_failure(listener, q, self.log.as_deref(), deadline, err)
                    }
                }),
            Err(()) => q.error(2),
        }
    }

    async fn resume(
        &mut self,
        guard: &mut PermitGuard,
        q: &Arc<Query<'static>>,
        mut pending: Pending,
        deadline: Instant,
        background: bool,
    ) -> Result<(), ()> {
        loop {
            // Lazy refreshes already hold a separate bounded background slot.
            guard.acquire(background)?;
            let listener = &guard.listener;
            if matches!(pending, Pending::Prefer(_) | Pending::Fallback(_))
                && listener.logger.enabled(Level::Warn)
                && self.log.is_none()
            {
                self.log = Some(Box::new(Context::new(
                    &listener.logger,
                    deadline - Duration::from_secs(5),
                )));
            }
            match pending {
                Pending::Netfilter(update) => {
                    match tokio::time::timeout_at(
                        deadline,
                        Box::pin(update.apply(deadline.into_std())),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            self.failure = "netfilter set update failed";
                            listener.logger.event(
                                Level::Warn,
                                &listener.tag,
                                self.failure,
                                || json!({"error": format!("{error:#}")}),
                            );
                            return Err(());
                        }
                        Err(_) => {
                            self.failure = "context deadline exceeded";
                            return Err(());
                        }
                    }
                }
                Pending::Prefer(selector) => {
                    let question = self.current.as_ref().unwrap_or(q).clone();
                    let race = Box::pin(self.prefer(listener, &question, deadline, &selector));
                    tokio::time::timeout_at(deadline, race)
                        .await
                        .map_err(|_| ())??;
                }
                Pending::Fallback(f) => {
                    let question = self.current.as_ref().unwrap_or(q).clone();
                    // Keep branch selection state out of ordinary forwarding futures.
                    let race = Box::pin(self.fallback(listener, &question, deadline, &f));
                    if !matches!(tokio::time::timeout_at(deadline, race).await, Ok(Ok(()))) {
                        self.failure = "no valid response from both primary and secondary";
                        return Err(());
                    }
                }
                Pending::CnameFollow(f) => {
                    let question = self.current.as_ref().unwrap_or(q).clone();
                    let follow = Box::pin(self.cname_follow(listener, &question, deadline, &f));
                    tokio::time::timeout_at(deadline, follow)
                        .await
                        .map_err(|_| ())??;
                }
                Pending::Forward(up) => {
                    let question = self.current.as_ref().unwrap_or(q);
                    let prepared;
                    let question = if let Some(outgoing) = self.edns.outgoing() {
                        prepared = Arc::new(question.sending(outgoing).ok_or(())?);
                        &prepared
                    } else {
                        question
                    };
                    let label = &self.frame.rules[self.frame.next - 1].label;
                    let reply = up
                        .resolve(
                            question,
                            deadline,
                            &mut self.log,
                            &listener.logger,
                            label.plugin(),
                        )
                        .await
                        .map_err(|e| self.failure = e)?;
                    self.install(reply.data);
                    self.edns.set_upstream(reply.options);
                    self.cacheable = reply.cacheable;
                }
                Pending::Sleep(delay) => {
                    if delay >= deadline.saturating_duration_since(Instant::now()) {
                        tokio::time::sleep_until(deadline).await;
                        return Err(());
                    }
                    tokio::time::sleep(delay).await;
                }
            }
            guard.release();
            if Instant::now() >= deadline {
                return Err(());
            }
            match self.advance(&guard.listener, q) {
                Break(reply) => return reply,
                Continue(next) => pending = next,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_cache_requires_an_unconditional_lookup_and_terminal_hit() {
        use crate::config::{compile, entry_cache};
        let config = include_str!("../examples/core.yaml");
        for (from, to) in [
            (
                "- exec: $local_cache",
                "- matches: qtype 1\n        exec: $local_cache",
            ),
            ("- matches: has_resp", "- matches: has_wanted_ans"),
            ("- matches: has_resp", "- matches: '!has_resp'"),
            ("exec: accept", "exec: ttl 5-25"),
            ("exec: $upstream", "exec: query_summary"),
        ] {
            let plan = compile(&config.replace(from, to)).unwrap();
            assert!(entry_cache(&plan.servers[0].entry).is_none(), "{to}");
        }
        let listener = compile(config).unwrap().servers.remove(0);
        assert!(entry_cache(&listener.entry).is_some());
        let mut raw = b"\0*\x01\0\0\x01\0\0\0\0\0\x01\x05local\x04test\0\0\x01\0\x01\0\0\x29\x04\xb0\0\0\x80\0\0\0".to_vec();
        let q = Query::parse(&raw).unwrap();
        let Break(mut expected) = resolve(&listener, q) else {
            panic!()
        };
        raw[..2].copy_from_slice(&[1, 2]);
        expected[..2].copy_from_slice(&[1, 2]);
        let q = Query::parse(&raw).unwrap();
        let Break(actual) = resolve(&listener, q.clone()) else {
            panic!()
        };
        assert_eq!(actual, expected);
        let req = request(&listener, &listener.entry);
        let Break(interpreted) = drive(
            &listener,
            q,
            req,
            false,
            Instant::now() + Duration::from_secs(5),
        ) else {
            panic!()
        };
        assert_eq!(actual, interpreted);
    }

    // Run with --release --ignored --nocapture to separate rule execution
    // costs from the UDP sockets and client. Never assert a timing threshold.
    #[test]
    #[ignore = "cache hit benchmark"]
    fn bench_entry_cache() {
        use std::hint::black_box;
        let listener = crate::config::compile(include_str!("../examples/core.yaml"))
            .unwrap()
            .servers
            .remove(0);
        let raw = b"\0*\x01\0\0\x01\0\0\0\0\0\0\x05local\x04test\0\0\x01\0\x01";
        let q = Query::parse(raw).unwrap();
        assert!(resolve(&listener, q).is_break());
        let run = |direct: bool, count: u32| {
            let start = Instant::now();
            for _ in 0..count {
                let query = Query::parse(black_box(raw)).unwrap();
                let reply = if direct {
                    resolve(black_box(&listener), query).break_value()
                } else {
                    let listener = black_box(&listener);
                    let req = request(listener, &listener.entry);
                    drive(
                        listener,
                        query,
                        req,
                        false,
                        Instant::now() + Duration::from_secs(5),
                    )
                    .break_value()
                }
                .unwrap();
                black_box(reply);
            }
            start.elapsed().as_nanos() as f64 / f64::from(count)
        };
        let n = if cfg!(debug_assertions) { 100 } else { 250_000 };
        run(false, n / 10);
        run(true, n / 10);
        for i in 0..10 {
            for direct in [i % 2 != 0, i % 2 == 0] {
                println!("round={i} direct={direct} ns={:.2}", run(direct, n));
            }
        }
    }

    #[test]
    fn terminal_cache_hit_needs_no_callback_storage() {
        let listener = crate::config::compile(include_str!("../examples/core.yaml"))
            .unwrap()
            .servers
            .remove(0);
        let q =
            Query::parse(b"\0*\x01\0\0\x01\0\0\0\0\0\0\x05local\x04test\0\0\x01\0\x01").unwrap();
        let mut miss = request(&listener, &listener.entry);
        assert!(matches!(miss.advance(&listener, &q), Break(Ok(()))));
        assert!(miss.frame.after.capacity() > 0);
        let mut hit = request(&listener, &listener.entry);
        assert!(matches!(hit.advance(&listener, &q), Break(Ok(()))));
        assert!(hit.answer.unwrap().ends_with(&[192, 0, 2, 1]));
        assert_eq!(hit.frame.next, 2);
        assert_eq!(hit.frame.after.capacity(), 0);
    }
}
