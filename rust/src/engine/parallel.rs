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
        self.spawn_branch_with(listener, q, deadline, frame, fallback, false)
    }

    fn spawn_branch_with(
        &mut self,
        listener: &Arc<Listener>,
        q: &Arc<Query<'static>>,
        deadline: Instant,
        frame: Frame,
        fallback: Option<(Arc<super::Label>, &'static str)>,
        clear_answer: bool,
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
            aliases: if clear_answer {
                Default::default()
            } else {
                self.aliases.clone()
            },
            current: None,
            frame,
            callers: Vec::new(),
            fuel: self.fuel,
            answer: if clear_answer {
                None
            } else {
                self.answer.clone()
            },
            spellings: if clear_answer {
                None
            } else {
                self.spellings.clone()
            },
            cacheable: if clear_answer { true } else { self.cacheable },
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

    pub(super) async fn cname_follow(
        &mut self,
        listener: &Arc<Listener>,
        q: &Arc<Query<'static>>,
        deadline: Instant,
        follow: &crate::cname::Follow,
    ) -> Result<(), ()> {
        use crate::cname::{
            ChainStep, Mode, assemble, extract_chain, original_name, should_follow_initial,
            wire_lower,
        };
        let Some(initial) = self.answer.as_deref() else {
            return Ok(());
        };
        let Some(orig_name) = original_name(q) else {
            return Ok(());
        };
        let Some(orig_wire) = wire_lower(&orig_name) else {
            return Ok(());
        };
        let trace = self.log.as_ref().and_then(|l| l.trace.clone());
        let label = self.frame.rules[self.frame.next - 1].label.clone();
        let emit = |result: &str, target: &str, depth: usize| {
            if let Some(trace) = &trace {
                trace.event(
                    "trace cname_follow",
                    serde_json::json!({
                        "plugin": label.plugin(),
                        "result": result,
                        "target": target,
                        "depth": depth,
                    }),
                );
            }
        };

        let mut visited = std::collections::HashSet::from([orig_wire]);
        let mut accumulated = Vec::new();
        let mut dnssec_seen = false;
        let (mut current_target, mut current_target_wire) =
            match extract_chain(q, initial, &orig_name, &mut visited, 0, follow.max_depth) {
                Some(ChainStep::Chain(info)) => {
                    dnssec_seen |= info.dnssec_protected;
                    if !should_follow_initial(follow.mode, &info) {
                        emit("skipped", &info.terminal.to_utf8(), info.cnames.len());
                        return Ok(());
                    }
                    accumulated.extend(info.cnames);
                    (info.terminal, info.terminal_wire)
                }
                Some(ChainStep::Loop) => {
                    emit("loop", &orig_name.to_utf8(), 0);
                    return Ok(());
                }
                Some(ChainStep::DepthExceeded) => {
                    emit("max_depth", &orig_name.to_utf8(), follow.max_depth);
                    return Ok(());
                }
                Some(ChainStep::NoCname) | None => return Ok(()),
            };

        loop {
            if Instant::now() >= deadline {
                return Err(());
            }
            let Some(next_q) = q.renamed(&current_target_wire) else {
                emit(
                    "fallback_original",
                    &current_target.to_utf8(),
                    accumulated.len(),
                );
                return Ok(());
            };
            let next_q = Arc::new(next_q);
            let Some(task) = self.spawn_branch_with(
                listener,
                &next_q,
                deadline,
                Frame::new(&follow.exec),
                None,
                true,
            ) else {
                emit(
                    "fallback_original",
                    &current_target.to_utf8(),
                    accumulated.len(),
                );
                return Ok(());
            };
            let Ok((branch, ok)) = task.await else {
                emit(
                    "fallback_original",
                    &current_target.to_utf8(),
                    accumulated.len(),
                );
                return Ok(());
            };
            if Instant::now() >= deadline {
                return Err(());
            }
            let Some(branch_answer) = branch.answer.filter(|_| ok) else {
                emit(
                    "fallback_original",
                    &current_target.to_utf8(),
                    accumulated.len(),
                );
                return Ok(());
            };
            let rcode = crate::records::rcode(&branch_answer);
            if matches!(rcode, 2 | 5) {
                emit(
                    "fallback_original",
                    &current_target.to_utf8(),
                    accumulated.len(),
                );
                return Ok(());
            }

            match extract_chain(
                q,
                &branch_answer,
                &current_target,
                &mut visited,
                accumulated.len(),
                follow.max_depth,
            ) {
                Some(ChainStep::Loop) => {
                    emit("loop", &current_target.to_utf8(), accumulated.len());
                    return Ok(());
                }
                Some(ChainStep::DepthExceeded) => {
                    emit("max_depth", &current_target.to_utf8(), accumulated.len());
                    return Ok(());
                }
                Some(ChainStep::Chain(next_info))
                    if !(follow.mode == Mode::OnlyCname && next_info.has_terminal_non_cname) =>
                {
                    dnssec_seen |= next_info.dnssec_protected;
                    accumulated.extend(next_info.cnames);
                    current_target = next_info.terminal;
                    current_target_wire = next_info.terminal_wire;
                }
                Some(ChainStep::NoCname) | Some(ChainStep::Chain(_)) => {
                    let Some(assembled) = assemble(
                        q,
                        &orig_name,
                        &accumulated,
                        &branch_answer,
                        &current_target,
                        follow.flatten,
                        dnssec_seen,
                    ) else {
                        emit(
                            "fallback_original",
                            &current_target.to_utf8(),
                            accumulated.len(),
                        );
                        return Ok(());
                    };
                    emit(
                        if assembled.flattened {
                            "flattened"
                        } else {
                            "followed"
                        },
                        &current_target.to_utf8(),
                        accumulated.len(),
                    );
                    if let (Some(log), Some(branch_log)) = (&mut self.log, branch.log) {
                        log.source = branch_log.source;
                    }
                    self.answer = Some(assembled.wire);
                    self.spellings = None;
                    self.aliases = Default::default();
                    self.cacheable = self.edns.adopt(branch.edns) && branch.cacheable;
                    self.generation += 1;
                    return Ok(());
                }
                None => {
                    emit(
                        "fallback_original",
                        &current_target.to_utf8(),
                        accumulated.len(),
                    );
                    return Ok(());
                }
            }
        }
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
