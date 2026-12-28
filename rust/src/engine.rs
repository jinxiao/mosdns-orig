mod parallel;
use crate::{
    cache::{Cache, Ticket},
    config::{Action, Listener, Rule},
    forward::Forward,
    wire::Query,
};
use std::{
    ops::ControlFlow::{self, Break, Continue},
    sync::Arc,
    time::Duration,
};
use tokio::time::Instant;

enum After {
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
    rules: Arc<Vec<Rule>>,
    next: usize,
    after: Vec<After>,
    // Jump targets share the caller's cache scope. Only a $tag call
    // establishes an independent frame.
    jumps: Vec<(Arc<Vec<Rule>>, usize)>,
}

impl Frame {
    fn remaining(&self) -> Self {
        Self {
            rules: self.rules.clone(),
            next: self.next,
            jumps: self.jumps.clone(),
            after: Vec::new(),
        }
    }

    fn new(rules: &Arc<Vec<Rule>>) -> Self {
        Self {
            rules: rules.clone(),
            next: 0,
            after: Vec::new(),
            jumps: Vec::new(),
        }
    }
}

enum Pending {
    Prefer(Arc<crate::selector::Selector>),
    Fallback(Arc<crate::config::Fallback>),
    Forward(Arc<Forward>),
    Sleep(Duration),
}

struct Request {
    edns: crate::edns::State,
    forks: Option<Arc<std::sync::atomic::AtomicUsize>>,
    aliases: crate::redirect::Aliases,
    current: Option<Arc<Query<'static>>>,
    frame: Frame,
    callers: Vec<Frame>,
    fuel: usize,
    answer: Option<Vec<u8>>,
    cacheable: bool,
    generation: usize,
    marks: Vec<u32>,
}

impl Request {
    fn set_answer(&mut self, answer: Vec<u8>) {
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
            generation: self.generation,
            cacheable: self.cacheable,
        };
        let listener = listener.clone();
        let q = q.clone().into_owned();
        tokio::spawn(async move {
            let _slot = slot;
            if let Continue(future) = drive(&listener, q, request, true) {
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
                if !rule.matches(q, self.answer.as_deref(), &self.marks, &self.aliases) {
                    continue;
                }
                match &rule.action {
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
                        for m in values {
                            if !self.marks.contains(m) {
                                self.marks.push(*m);
                            }
                        }
                        continue;
                    }
                    Action::DropResponse => {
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
                    Action::Cache(cache) => {
                        let Some(partition) = self.edns.partition() else {
                            continue;
                        };
                        let hit = cache.lookup(q, partition);
                        // A hit alone must not refresh its own expiration.
                        // A miss may already have an answer at entry. Go stores
                        // it even when subsequent rules only adjust its TTL.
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
                        if let Some(hit) = hit {
                            if let Some(ticket) = hit.refresh {
                                self.refresh(listener, q, cache, ticket, partition);
                            }
                            self.set_answer(hit.data);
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
                        if let Some(reply) = zone.answer(q) {
                            self.set_answer(reply);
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
                    Action::Sleep(0) => continue,
                    Action::Sleep(ms) => {
                        return Continue(Pending::Sleep(Duration::from_millis(*ms)));
                    }
                    Action::Forward(up) => return Continue(Pending::Forward(up.clone())),
                }
            } else if let Some((rules, next)) = self.frame.jumps.pop() {
                self.frame.rules = rules;
                self.frame.next = next;
                continue;
            }
            for action in self.frame.after.drain(..).rev() {
                let q = self.current.as_deref().unwrap_or(original);
                match action {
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
                            let Some(restored) = crate::redirect::restore(answer, before, q) else {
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
) -> ControlFlow<Vec<u8>, impl Future<Output = Vec<u8>> + use<>> {
    resolve_at(listener, query, &listener.entry)
}

pub fn resolve_at(
    listener: &Arc<Listener>,
    query: Query<'_>,
    rules: &Arc<Vec<Rule>>,
) -> ControlFlow<Vec<u8>, impl Future<Output = Vec<u8>> + use<>> {
    let req = Request {
        edns: Default::default(),
        forks: None,
        aliases: Default::default(),
        current: None,
        frame: Frame::new(rules),
        callers: Vec::new(),
        fuel: 65536,
        answer: None,
        generation: 0,
        cacheable: true,
        marks: Vec::new(),
    };
    drive(listener, query, req, false)
}

fn drive(
    listener: &Arc<Listener>,
    query: Query<'_>,
    mut req: Request,
    background: bool,
) -> ControlFlow<Vec<u8>, impl Future<Output = Vec<u8>> + Send + use<>> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let pending = match req.advance(listener, &query) {
        Break(result) => return Break(req.finish(&query, result)),
        Continue(pending) => pending,
    };
    // Only suspended queries outlive the receive buffer and need a task and a permit.
    let q = Arc::new(query.into_owned());
    let listener = listener.clone();
    Continue(async move {
        let result = req
            .resume(&listener, &q, pending, deadline, background)
            .await;
        req.finish(&q, result)
    })
}

impl Request {
    // A branch which ran out of rules without an answer must remain
    // distinguishable from one which explicitly replied REFUSED.
    fn finish(self, q: &Query, result: Result<(), ()>) -> Vec<u8> {
        match result {
            Ok(()) => q.finish_with_options(
                self.answer.unwrap_or_else(|| q.error(5)),
                self.edns.response(),
            ),
            Err(()) => q.error(2),
        }
    }

    async fn resume(
        &mut self,
        listener: &Arc<Listener>,
        q: &Arc<Query<'static>>,
        mut pending: Pending,
        deadline: Instant,
        background: bool,
    ) -> Result<(), ()> {
        loop {
            // Lazy refreshes already hold a separate bounded background slot.
            let Ok(slot) = (!background)
                .then(|| listener.permits.try_acquire())
                .transpose()
            else {
                return Err(());
            };
            match pending {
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
                    tokio::time::timeout_at(deadline, race)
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
                    let Some(reply) = up.resolve(question, deadline).await else {
                        return Err(());
                    };
                    self.set_answer(reply.data);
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
            drop(slot);
            if Instant::now() >= deadline {
                return Err(());
            }
            match self.advance(listener, q) {
                Break(reply) => return reply,
                Continue(next) => pending = next,
            }
        }
    }
}
