use crate::{
    config::{Action, Listener, Rule},
    wire::Query,
};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

struct Request<'a> {
    listener: &'a Listener,
    query: Arc<Query>,
    answer: Option<Vec<u8>>,
    deadline: Instant,
    generation: usize,
}

impl Request<'_> {
    async fn execute(&mut self, rules: &[Rule], mut fuel: usize, depth: u8) -> Option<usize> {
        let mut stores = Vec::new();
        let depth = depth.checked_sub(1)?;
        for rule in rules {
            fuel = fuel.checked_sub(1)?;
            if !rule.matches(&self.query, self.answer.is_some()) {
                continue;
            }
            let reply = match &rule.action {
                Action::Accept => break,
                Action::Reject(code) => {
                    self.answer = Some(self.query.error(*code));
                    self.generation += 1;
                    break;
                }
                Action::Local(ips) => self.query.local(ips),
                Action::Cache(cache) => {
                    let hit = cache.get(self.query.key());
                    // Never reinsert a cache hit with a fresh expiration.
                    stores.push((cache, self.generation + usize::from(hit.is_some())));
                    hit
                }
                Action::Call(chain) => {
                    fuel = Box::pin(self.execute(chain, fuel, depth)).await?;
                    continue;
                }
                Action::Forward(up) => {
                    // Only waiting on the network consumes a permit. Never
                    // queue a local answer behind a saturated resolver.
                    let _slot = self.listener.permits.try_acquire().ok()?;
                    Some(up.resolve(self.query.clone(), self.deadline).await?)
                }
            };
            if let Some(answer) = reply {
                self.answer = Some(answer);
                self.generation += 1;
            }
        }
        if let Some(answer) = &self.answer {
            for (cache, when) in stores.into_iter().rev() {
                if self.generation > when {
                    cache.put(self.query.key(), answer)
                }
            }
        }
        Some(fuel)
    }
}

pub async fn resolve(listener: &Listener, query: Query) -> Vec<u8> {
    let mut req = Request {
        listener,
        query: Arc::new(query),
        answer: None,
        generation: 0,
        deadline: Instant::now() + Duration::from_secs(5),
    };
    let reply = match req.execute(&listener.entry, 65536, 32).await {
        None => req.query.error(2),
        Some(_) => req.answer.unwrap_or_else(|| req.query.error(5)),
    };
    req.query.finish(reply)
}
