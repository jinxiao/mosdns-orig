//! Check chains of unary quantifiers around a non-nullable body.
//! The only destinations after following choices are the body and the
//! continuation. More than one path to either prevents one-pass matching.
use super::{Ast, Flags, Range, Rep, Step};

const BODY: usize = 0;
const EXIT: usize = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Star,
    Plus,
    Optional,
}

pub(super) struct Chain {
    edges: Vec<[usize; 2]>,
    entry: usize,
}

impl Chain {
    pub(super) fn parse(expr: &Ast, mut flags: Flags) -> Option<(Self, &Ast, Flags)> {
        let mut ops = Vec::new();
        let mut depth = 0;
        let mut part = expr;
        loop {
            match part {
                Ast::Group(g) if !g.is_capturing() => {
                    flags.set(g.flags()?);
                    part = &g.ast;
                }
                Ast::Repetition(r) => {
                    let op = match r.op.kind {
                        Rep::ZeroOrOne | Rep::Range(Range::Bounded(0, 1)) => Op::Optional,
                        Rep::ZeroOrMore | Rep::Range(Range::AtLeast(0)) => Op::Star,
                        Rep::OneOrMore | Rep::Range(Range::AtLeast(1)) => Op::Plus,
                        _ => break,
                    };
                    depth += 1;
                    let pair = (op, r.greedy == flags.swap);
                    if ops.last() != Some(&pair) {
                        ops.push(pair);
                    }
                    part = &r.ast;
                }
                _ => break,
            }
        }
        if depth < 2 {
            return None;
        }
        let mut edges = vec![[EXIT, EXIT]; 2];
        let mut entry = BODY;
        let mut pending = vec![(BODY, 0)];
        for (op, lazy) in ops.into_iter().rev() {
            // A star around a nullable expression is an optional plus.
            let nullable = entry != BODY;
            if op != Op::Optional {
                let pc = edges.len();
                for (node, side) in pending.drain(..) {
                    edges[node][side] = pc;
                }
                edges.push(if lazy { [EXIT, entry] } else { [entry, EXIT] });
                pending.push((pc, usize::from(!lazy)));
                if op == Op::Star && !nullable {
                    entry = pc;
                }
            }
            if op == Op::Optional || (op == Op::Star && nullable) {
                pending.push((edges.len(), usize::from(!lazy)));
                edges.push(if lazy { [EXIT, entry] } else { [entry, EXIT] });
                entry = edges.len() - 1;
            }
        }
        Some((Self { edges, entry }, part, flags))
    }

    pub(super) fn cost(&self) -> usize {
        self.edges.len() - 2
    }
    pub(super) fn mandatory(&self) -> bool {
        self.entry == BODY
    }
    pub(super) fn loops(&self) -> bool {
        self.edges[BODY][0] != EXIT
    }

    pub(super) fn deterministic(&self, block: &[Step], next_choice: bool) -> bool {
        let mut edges = self.edges.clone();
        let is_choice = |id| match id {
            BODY => matches!(block.first(), Some(Step::Choice(_))),
            EXIT => next_choice,
            _ => true,
        };
        // In instruction order, bypass a loop of two empty transitions
        // or a nested choice with a shared default destination. Go leaves
        // a fork alone when both successors are themselves choices.
        for pc in 2..edges.len() {
            let [left, right] = edges[pc];
            let side = match (is_choice(left), is_choice(right)) {
                (true, false) => 0,
                (false, true) => 1,
                _ => continue,
            };
            let child = edges[pc][side];
            if child <= EXIT {
                continue;
            }
            let direct = edges[pc][1 - side];
            let back = usize::from(edges[child][0] != pc && edges[child][1] == pc);
            if edges[child][back] == pc {
                edges[child][back] = direct;
            }
            if edges[child][back] == direct {
                edges[pc][side] = edges[child][1 - back];
            }
        }
        // The entry and the instruction after consuming a body are
        // checked once apiece. When both are the same instruction, a
        // back edge to that unfinished root contributes no runes. A
        // second visit from a different root sees its completed set.
        let after = edges[BODY][0];
        if self.entry != after {
            return [self.entry, after]
                .into_iter()
                .all(|root| root <= EXIT || matches!(edges[root], [BODY, EXIT] | [EXIT, BODY]));
        }
        let mut visited = vec![false; edges.len()];
        visited[self.entry] = true;
        let mut pending = edges[self.entry].to_vec();
        while let Some(pc) = pending.pop() {
            if pc == self.entry {
                continue;
            }
            if visited[pc] {
                return false;
            }
            visited[pc] = true;
            if pc > EXIT {
                pending.extend(edges[pc]);
            }
        }
        visited[BODY] && visited[EXIT]
    }
}
