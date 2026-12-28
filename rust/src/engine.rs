use crate::{
    cache::Cache,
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

// A call resumes at the next rule. Each sequence commits its own caches
// on return, before its caller can replace the answer.
struct Frame {
    rules: Arc<Vec<Rule>>,
    next: usize,
    stores: Vec<(Arc<Cache>, usize)>,
    // Jump targets share the caller's cache scope. Only a $tag call
    // establishes an independent frame.
    jumps: Vec<(Arc<Vec<Rule>>, usize)>,
}

impl Frame {
    fn new(rules: &Arc<Vec<Rule>>) -> Self {
        Self {
            rules: rules.clone(),
            next: 0,
            stores: Vec::new(),
            jumps: Vec::new(),
        }
    }
}

enum Pending {
    Forward(Arc<Forward>),
    Sleep(Duration),
}

struct Request {
    frame: Frame,
    callers: Vec<Frame>,
    fuel: usize,
    answer: Option<Vec<u8>>,
    generation: usize,
    marks: Vec<u32>,
}

impl Request {
    fn set_answer(&mut self, answer: Vec<u8>) {
        self.answer = Some(answer);
        self.generation += 1;
    }

    // Run until completion or the next network operation. Never replay a
    // prefix after a cache miss: it may already have changed the answer.
    fn advance(&mut self, q: &Query) -> ControlFlow<Vec<u8>, Pending> {
        loop {
            if let Some(rule) = self.frame.rules.get(self.frame.next) {
                if self.fuel == 0 {
                    return Break(q.error(2));
                }
                self.fuel -= 1;
                self.frame.next += 1;
                if !rule.matches(q, self.answer.as_deref(), &self.marks) {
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
                    Action::Cache(cache) => {
                        let hit = cache.get(q.key());
                        // A hit alone must not refresh its own expiration.
                        // A miss may already have an answer at entry. Go stores
                        // it even when subsequent rules only adjust its TTL.
                        let when = if hit.is_some() {
                            self.generation + 1
                        } else {
                            0
                        };
                        self.frame.stores.push((cache.clone(), when));
                        if let Some(reply) = hit {
                            self.set_answer(reply);
                        }
                        continue;
                    }
                    Action::Call(chain) => {
                        if self.callers.len() == 31 {
                            return Break(q.error(2));
                        }
                        let child = Frame::new(chain);
                        self.callers.push(std::mem::replace(&mut self.frame, child));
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
            if let Some(answer) = &self.answer {
                for (cache, when) in self.frame.stores.drain(..).rev() {
                    if self.generation > when {
                        cache.put(q.key(), answer);
                    }
                }
            }
            let Some(parent) = self.callers.pop() else {
                return Break(q.finish(self.answer.take().unwrap_or_else(|| q.error(5))));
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
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut req = Request {
        frame: Frame::new(rules),
        callers: Vec::new(),
        fuel: 65536,
        answer: None,
        generation: 0,
        marks: Vec::new(),
    };
    let mut pending = req.advance(&query)?;
    // Only suspended queries outlive the receive buffer and need a task and a permit.
    let q = Arc::new(query.into_owned());
    let listener = listener.clone();
    Continue(async move {
        loop {
            let Ok(_slot) = listener.permits.try_acquire() else {
                return q.error(2);
            };
            match pending {
                Pending::Forward(up) => {
                    let Some(reply) = up.resolve(q.clone(), deadline).await else {
                        return q.error(2);
                    };
                    req.set_answer(reply);
                }
                Pending::Sleep(delay) => {
                    if delay >= deadline.saturating_duration_since(Instant::now()) {
                        tokio::time::sleep_until(deadline).await;
                        return q.error(2);
                    }
                    tokio::time::sleep(delay).await;
                }
            }
            drop(_slot);
            match req.advance(&q) {
                Break(reply) => return reply,
                Continue(next) => pending = next,
            }
        }
    })
}
