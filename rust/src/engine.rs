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
}

impl Frame {
    fn new(rules: &Arc<Vec<Rule>>) -> Self {
        Self {
            rules: rules.clone(),
            next: 0,
            stores: Vec::new(),
        }
    }
}

struct Request {
    frame: Frame,
    callers: Vec<Frame>,
    fuel: usize,
    answer: Option<Vec<u8>>,
    generation: usize,
}

impl Request {
    fn set_answer(&mut self, answer: Vec<u8>) {
        self.answer = Some(answer);
        self.generation += 1;
    }

    // Run until completion or the next network operation. Never replay a
    // prefix after a cache miss: it may already have changed the answer.
    fn advance(&mut self, q: &Query) -> ControlFlow<Vec<u8>, Arc<Forward>> {
        loop {
            if let Some(rule) = self.frame.rules.get(self.frame.next) {
                if self.fuel == 0 {
                    return Break(q.error(2));
                }
                self.fuel -= 1;
                self.frame.next += 1;
                if !rule.matches(q, self.answer.is_some()) {
                    continue;
                }
                match &rule.action {
                    Action::Accept => (),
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
                        let when = self.generation + usize::from(hit.is_some());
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
                    Action::Forward(up) => return Continue(up.clone()),
                }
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
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut req = Request {
        frame: Frame::new(&listener.entry),
        callers: Vec::new(),
        fuel: 65536,
        answer: None,
        generation: 0,
    };
    let mut up = req.advance(&query)?;
    // Only forwards outlive the receive buffer and need a task and a permit.
    let q = Arc::new(query.into_owned());
    let listener = listener.clone();
    Continue(async move {
        loop {
            let reply = {
                let Ok(_slot) = listener.permits.try_acquire() else {
                    return q.error(2);
                };
                up.resolve(q.clone(), deadline).await
            };
            let Some(reply) = reply else {
                return q.error(2);
            };
            req.set_answer(reply);
            match req.advance(&q) {
                Break(reply) => return reply,
                Continue(next) => up = next,
            }
        }
    })
}
