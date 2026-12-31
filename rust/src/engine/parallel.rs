//! Branches have private rule stacks and query state. A losing branch may
//! finish (and warm its own caches) but never extend the client's deadline.
use super::{Frame, Listener, Query, Request};
use crate::config::Fallback;
use std::{
    ops::ControlFlow::{Break, Continue},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::Semaphore,
    task::JoinHandle,
    time::{Instant, sleep},
};

type Branch = JoinHandle<(Request, bool)>;

impl Request {
    fn spawn_branch(
        &mut self,
        listener: &Arc<Listener>,
        q: &Arc<Query<'static>>,
        deadline: Instant,
        frame: Frame,
        fallback: Option<(Arc<super::Label>, &'static str)>,
    ) -> Option<Branch> {
        // The parent already owns its listener permit. Bound both simultaneous
        // tasks and total work from nested fan-out, without waiting for a slot.
        static TASKS: Semaphore = Semaphore::const_new(4096);
        let slot = TASKS.try_acquire().ok()?;
        let forks = self
            .forks
            .get_or_insert_with(|| Arc::new(AtomicUsize::new(0)));
        if forks.fetch_add(1, Ordering::Relaxed) >= 256 || Instant::now() >= deadline {
            return None;
        }
        let mut branch = Request {
            log: self.log.clone(),
            failure: self.failure,
            edns: self.edns.clone(),
            forks: Some(forks.clone()),
            aliases: self.aliases.clone(),
            current: None,
            frame,
            callers: Vec::new(),
            fuel: self.fuel,
            answer: self.answer.clone(),
            spellings: self.spellings.clone(),
            cacheable: self.cacheable,
            generation: self.generation,
            marks: self.marks.clone(),
        };
        let listener = listener.clone();
        let q = q.clone();
        Some(tokio::spawn(async move {
            let _slot = slot;
            if Instant::now() >= deadline {
                return (branch, false);
            }
            let result = match branch.advance(&listener, &q) {
                Break(result) => result,
                Continue(pending) => {
                    let mut guard = super::PermitGuard {
                        listener,
                        held: false,
                    };
                    branch.resume(&mut guard, &q, pending, deadline, true).await
                }
            };
            if result.is_err() {
                branch.failed(&q, deadline);
                if let Some((label, msg)) = fallback
                    && let Some(log) = &branch.log
                {
                    log.logger
                        .event(crate::logging::Level::Warn, label.plugin(), msg, || {
                            log.summary(&q, branch.answer.as_deref(), Some(branch.failure))
                        });
                }
            }
            (branch, result.is_ok())
        }))
    }

    pub(super) async fn fallback(
        &mut self,
        listener: &Arc<Listener>,
        q: &Arc<Query<'static>>,
        deadline: Instant,
        f: &Fallback,
    ) -> Result<(), ()> {
        let log = self.log.as_ref().and_then(|l| l.trace.clone());
        let label = self.frame.rules[self.frame.next - 1].label.clone();
        let record = |branch: &str, result: &str| {
            if let Some(trace) = &log {
                trace.event(
                    "trace fallback",
                    serde_json::json!({"fallback":label.plugin(),"branch":branch,"result":result}),
                );
            }
        };
        let mut start = |rules, branch| {
            record(branch, "start");
            let task = self.spawn_branch(
                listener,
                q,
                deadline,
                Frame::new(rules),
                Some((
                    label.clone(),
                    if branch == "primary" {
                        "primary error"
                    } else {
                        "secondary error"
                    },
                )),
            );
            async move {
                task?
                    .await
                    .ok()
                    .filter(|(r, ok)| *ok && r.answer.is_some())
                    .map(|(r, _)| (branch, r))
            }
        };
        let primary = start(&f.primary, "primary");
        tokio::pin!(primary);
        let standby = f.always_standby.then(|| start(&f.secondary, "secondary"));
        let delay = f
            .threshold
            .min(deadline.saturating_duration_since(Instant::now()));
        let (branch, winner) = tokio::select! {
            result = &mut primary => match result {
                Some(answer) => Some(answer),
                None => standby.unwrap_or_else(|| start(&f.secondary,"secondary")).await,
            },
            _ = sleep(delay) => {
                // The threshold opens the race. A slower secondary can
                // still lose to the primary after this point.
                let secondary = standby.unwrap_or_else(|| start(&f.secondary,"secondary"));
                tokio::pin!(secondary);
                tokio::select! {
                    Some(answer) = &mut primary => Some(answer),
                    Some(answer) = &mut secondary => Some(answer),
                    else => None,
                }
            }
        }
        .ok_or(())?;
        // A timer and an already-completed standby may be ready together.
        if Instant::now() >= deadline {
            return Err(());
        }
        record(branch, "selected");
        if let (Some(log), Some(winner_log)) = (&mut self.log, winner.log) {
            log.source = winner_log.source;
        }
        self.answer = winner.answer;
        self.spellings = winner.spellings;
        self.aliases = winner.aliases;
        self.cacheable = self.edns.adopt(winner.edns) && winner.cacheable;
        self.generation += 1;
        Ok(())
    }
}

impl Request {
    pub(super) async fn prefer(
        &mut self,
        listener: &Arc<Listener>,
        q: &Arc<Query<'static>>,
        deadline: Instant,
        selector: &Arc<crate::selector::Selector>,
    ) -> Result<(), ()> {
        // Both queries run only the remainder of this chain (including
        // jump returns). Outer callbacks run once on the selected answer.
        let mut probe = self.frame.remaining();
        probe.after.push(super::After::Remember(selector.clone()));
        let mut original = self
            .spawn_branch(listener, q, deadline, self.frame.remaining(), None)
            .ok_or(())?;
        let check = Arc::new(q.with_type(selector.preferred));
        let label = self.frame.rules[self.frame.next - 1].label.clone();
        let reference = self.spawn_branch(
            listener,
            &check,
            deadline,
            probe,
            Some((label, "reference query routine err")),
        );
        self.frame.delegated = true;
        self.frame.next = self.frame.rules.len();
        self.frame.jumps.clear();
        let preferred = async {
            let Some(task) = reference else {
                return false;
            };
            task.await
                .ok()
                .is_some_and(|(result, ok)| ok && selector.present(result.answer.as_deref()))
        };
        tokio::pin!(preferred);
        let result = tokio::select! {
            block = &mut preferred => {
                if block { None } else { Some(original.await) }
            },
            result = &mut original => {
                let block = tokio::time::timeout(Duration::from_millis(500), preferred).await.unwrap_or(false);
                if block { None } else { Some(result) }
            }
        };
        if Instant::now() >= deadline {
            return Err(());
        }
        if let Some(result) = result {
            let (passed, ok) = result.map_err(|_| ())?;
            self.log = passed.log;
            self.edns = passed.edns;
            self.answer = passed.answer;
            self.spellings = passed.spellings;
            self.aliases = passed.aliases;
            self.marks = passed.marks;
            self.fuel = passed.fuel;
            self.cacheable = passed.cacheable;
            self.generation = passed.generation;
            self.failure = passed.failure;
            if !ok {
                return Err(());
            }
        } else {
            self.set_answer(q.blocked());
        }
        Ok(())
    }
}
