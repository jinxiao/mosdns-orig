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
    Restore(Option<Arc<Query<'static>>>),
    Cache(Store),
    Reverse(Arc<crate::reverse::Reverse>),
}

struct Store {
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
    Forward(Arc<Forward>),
    Sleep(Duration),
}

struct Request {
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
    ) {
        static UPDATES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(256);
        let Ok(slot) = UPDATES.try_acquire() else {
            return;
        };
        // Resume at the rule after this cache, before installing the stale
        // answer. Jumps continue, but a $tag caller is outside this scope.
        let request = Request {
            aliases: self.aliases.clone(),
            current: None,
            frame: Frame {
                rules: self.frame.rules.clone(),
                next: self.frame.next,
                jumps: self.frame.jumps.clone(),
                after: vec![After::Cache(Store {
                    cache: cache.clone(),
                    when: 0,
                    ticket: Some(ticket),
                })],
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
    ) -> ControlFlow<Vec<u8>, Pending> {
        loop {
            let q = self.current.as_deref().unwrap_or(original);
            if let Some(rule) = self.frame.rules.get(self.frame.next) {
                if self.fuel == 0 {
                    return Break(original.error(2));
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
                                return Break(original.error(2));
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
                    Action::Cache(cache) => {
                        let hit = cache.get(q);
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
                            when,
                            ticket: None,
                        }));
                        if let Some(hit) = hit {
                            if let Some(ticket) = hit.refresh {
                                self.refresh(listener, q, cache, ticket);
                            }
                            self.set_answer(hit.data);
                        }
                        continue;
                    }
                    Action::Call(chain) => {
                        if self.callers.len() == 31 {
                            return Break(original.error(2));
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
                    After::Restore(previous) => {
                        if let Some(answer) = &mut self.answer {
                            let before = previous.as_deref().unwrap_or(original);
                            let Some(restored) = crate::redirect::restore(answer, before, q) else {
                                return Break(original.error(2));
                            };
                            *answer = restored;
                            self.aliases.prepend(q.spelling.as_ref());
                            self.cacheable &= q.spelling.is_none();
                        }
                        self.current = previous;
                    }
                    After::Cache(store) => {
                        if self.cacheable
                            && self.generation > store.when
                            && let Some(answer) = &self.answer
                        {
                            store.cache.put(q, answer, store.ticket.as_ref());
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
                return Break(
                    original.finish(self.answer.take().unwrap_or_else(|| original.error(5))),
                );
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
    let mut pending = req.advance(listener, &query)?;
    // Only suspended queries outlive the receive buffer and need a task and a permit.
    let q = Arc::new(query.into_owned());
    let listener = listener.clone();
    Continue(async move {
        loop {
            // Lazy refreshes already hold a separate bounded background slot.
            let Ok(slot) = (!background)
                .then(|| listener.permits.try_acquire())
                .transpose()
            else {
                return q.error(2);
            };
            match pending {
                Pending::Forward(up) => {
                    let question = req.current.as_ref().unwrap_or(&q).clone();
                    let Some(reply) = up.resolve(question, deadline).await else {
                        return q.error(2);
                    };
                    req.set_answer(reply.data);
                    req.cacheable = reply.cacheable;
                }
                Pending::Sleep(delay) => {
                    if delay >= deadline.saturating_duration_since(Instant::now()) {
                        tokio::time::sleep_until(deadline).await;
                        return q.error(2);
                    }
                    tokio::time::sleep(delay).await;
                }
            }
            drop(slot);
            match req.advance(&listener, &q) {
                Break(reply) => return reply,
                Continue(next) => pending = next,
            }
        }
    })
}
