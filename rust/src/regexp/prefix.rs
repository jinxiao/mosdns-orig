//! Go's anchored one-pass matcher converts only its leading literal
//! instructions to UTF-8. A surrogate there becomes U+FFFD. Elsewhere
//! the same code point cannot match valid UTF-8. Inspect the syntax before
//! HIR simplification can discard empty groups or collapse character sets.
mod loops;
use anyhow::Result;
use regex_syntax::{
    ast::{self, Ast, Flag, RepetitionKind as Rep, RepetitionRange as Range},
    hir::{Class, HirKind, translate::TranslatorBuilder},
};
use std::ops::Range as Span;

#[derive(Clone, Copy, Default)]
struct Flags {
    fold: bool,
    swap: bool,
    multi: bool,
    dot: bool,
}
impl Flags {
    fn set(&mut self, flags: &ast::Flags) {
        self.swap = flags.flag_state(Flag::SwapGreed).unwrap_or(self.swap);
        self.fold = flags.flag_state(Flag::CaseInsensitive).unwrap_or(self.fold);
        self.multi = flags.flag_state(Flag::MultiLine).unwrap_or(self.multi);
        self.dot = flags
            .flag_state(Flag::DotMatchesNewLine)
            .unwrap_or(self.dot);
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Rune {
    Literal(char),
    Surrogate(u32),
    // Retain sorted, disjoint ranges (including case folds).
    Set(usize),
    Unknown,
}

struct Edit {
    pos: Span<usize>,
    replacement: String,
}

enum Step {
    Start,
    End,
    Nop,
    Capture,
    Assertion,
    Char(Rune, Span<usize>, Vec<Edit>),
    Choice(Branches),
}

// A choice may also end in an optional suffix. For (ab?)?c the next
// character must be distinct from both a (enter the group) and b (take
// the suffix), though only a can start the group.
struct Branches {
    // A shortcut through adjacent quantifiers can require a non-choice
    // successor. Propagate this requirement across enclosing branches.
    plain_exit: bool,
    first: Vec<Rune>,
    nullable: bool,
    tail: Vec<Rune>,
}

struct Set {
    ranges: Box<[(char, char)]>,
    surrogate: bool,
}
struct Program<'a> {
    sets: Vec<Set>,
    ranges_left: usize,
    source: &'a str,
    markers: &'a [(usize, u32)],
    steps: Vec<Step>,
    size: usize,
}

fn span(expr: &Ast) -> Span<usize> {
    expr.span().start.offset..expr.span().end.offset
}

impl Program<'_> {
    fn emit(&mut self, step: Step) -> Option<()> {
        self.size += 1;
        if self.size >= 1000 {
            return None;
        }
        self.steps.push(step);
        Some(())
    }

    fn visit(&mut self, expr: &Ast, flags: &mut Flags) -> Option<()> {
        use ast::AssertionKind as A;
        match expr {
            Ast::Empty(_) => self.emit(Step::Nop),
            Ast::Flags(f) => {
                flags.set(&f.flags);
                Some(())
            }
            Ast::Assertion(a) => self.emit(match a.kind {
                A::StartText => Step::Start,
                A::EndText => Step::End,
                A::StartLine if !flags.multi => Step::Start,
                A::EndLine if !flags.multi => Step::End,
                _ => Step::Assertion,
            }),
            Ast::Concat(c) => {
                for part in &c.asts {
                    self.visit(part, flags)?;
                }
                Some(())
            }
            Ast::Group(g) => {
                let mut local = *flags;
                if let Some(options) = g.flags() {
                    local.set(options);
                    let before = self.size;
                    self.visit(&g.ast, &mut local)?;
                    if self.size == before {
                        return self.emit(Step::Nop);
                    }
                    Some(())
                } else {
                    self.emit(Step::Capture)?;
                    self.visit(&g.ast, &mut local)?;
                    self.emit(Step::Capture)
                }
            }
            Ast::Alternation(a) => self.alternatives(a, flags),
            Ast::Repetition(r) => self.repeat(expr, r, flags),
            Ast::Literal(l) if !flags.fold => {
                self.emit(Step::Char(Rune::Literal(l.c), span(expr), vec![]))
            }
            _ => self.rune(expr, *flags),
        }
    }

    // Go factors a common literal prefix before testing whether a single
    // input character can select the branch. For a|aa the suffix is |a,
    // so its first set must also be disjoint from the following atom.
    fn alternatives(&mut self, a: &ast::Alternation, flags: &mut Flags) -> Option<()> {
        fn strip_group(mut part: &Ast) -> &Ast {
            while let Ast::Group(g) = part {
                if g.is_capturing() {
                    break;
                }
                part = &g.ast;
            }
            part
        }
        fn singleton(steps: &[Step], parts: &[Ast]) -> Option<Rune> {
            match (steps, parts) {
                ([Step::Char(r, ..)], [p]) if !matches!(strip_group(p), Ast::Repetition(_)) => {
                    Some(*r)
                }
                _ => None,
            }
        }
        let mut arms = Vec::new();
        for branch in &a.asts {
            let parts = match branch {
                Ast::Concat(c) => c.asts.as_slice(),
                _ => std::slice::from_ref(branch),
            };
            let at = self.steps.len();
            self.visit(branch, flags)?;
            // Account for empty suffixes after factoring. Go coalesces
            // adjacent empty alternatives into one instruction.
            if matches!(self.steps[at..], [Step::Nop])
                && matches!(strip_group(branch), Ast::Empty(_) | Ast::Flags(_))
            {
                self.steps.pop();
                self.size -= 1;
            }
            arms.push((self.steps.split_off(at), parts));
            if arms.len() >= 1000 {
                return None;
            }
        }
        if arms.len() < 2 {
            return None;
        }
        // The Go parser merges adjacent character alternatives as it
        // reads '|', before looking for shared prefixes. In b|a|ab this
        // leaves [ab]|ab, which cannot dispatch on the first character.
        let pos = a.span.start.offset..a.span.end.offset;
        let mut merged = Vec::new();
        let mut iter = arms.into_iter().peekable();
        while let Some((mut steps, parts)) = iter.next() {
            if let Some(first) = singleton(&steps, parts) {
                let mut run = vec![first];
                while let Some(next) = iter.peek().and_then(|(s, p)| singleton(s, p)) {
                    run.push(next);
                    iter.next();
                }
                if run.len() > 1 {
                    self.size -= run.len() - 1;
                    let rune = self.union(&run);
                    // Keep the original span of an unchanged literal so
                    // it can still factor with a longer adjacent branch.
                    if !matches!(rune, Rune::Literal(_)) {
                        steps[0] = Step::Char(rune, pos.clone(), vec![]);
                    }
                }
            }
            merged.push((steps, parts));
        }
        if merged.len() == 1 {
            self.steps.append(&mut merged[0].0);
            return Some(());
        }
        self.factor(&mut merged, *flags, pos)
    }

    fn union(&mut self, run: &[Rune]) -> Rune {
        if run.iter().all(|&r| r == run[0]) {
            return run[0];
        }
        let mut ranges = Vec::new();
        let mut surrogate = false;
        for &rune in run {
            match rune {
                Rune::Literal(c) => ranges.push((c, c)),
                Rune::Surrogate(_) => surrogate = true,
                Rune::Set(i) => {
                    surrogate |= self.sets[i].surrogate;
                    ranges.extend_from_slice(&self.sets[i].ranges);
                }
                Rune::Unknown => return Rune::Unknown,
            }
        }
        ranges.sort_unstable();
        let mut n = 0;
        for i in 0..ranges.len() {
            let (lo, hi) = ranges[i];
            if n > 0 && ranges[n - 1].1 >= lo {
                ranges[n - 1].1 = ranges[n - 1].1.max(hi);
            } else {
                ranges[n] = (lo, hi);
                n += 1;
            }
        }
        ranges.truncate(n);
        self.set(ranges.into_iter(), surrogate)
    }

    fn factor(
        &mut self,
        arms: &mut [(Vec<Step>, &[Ast])],
        flags: Flags,
        pos: Span<usize>,
    ) -> Option<()> {
        // Match each leading instruction to its original syntax. Go
        // factors before simplifying counted copies and case flags.
        let key = |arm: &(Vec<Step>, &[Ast]), i: usize| {
            let part = arm.1.get(i)?;
            let (part, counted) = match part {
                Ast::Repetition(r) => {
                    let n = match r.op.kind {
                        Rep::Range(Range::Exactly(n)) => n,
                        Rep::Range(Range::Bounded(n, m)) if n == m => n,
                        _ => return None,
                    };
                    (&*r.ast, Some((n, r.greedy)))
                }
                part => (part, None),
            };
            let folded = flags.fold && matches!(part, Ast::Literal(_));
            // a{0}|a{0} factors as a{0} followed by an empty match.
            // a{0}| has two distinct empty paths before simplification.
            match (arm.0.get(i)?, part, counted) {
                (Step::Nop, Ast::Literal(l), Some((0, _))) => Some((l.c, counted, folded)),
                (Step::Char(Rune::Literal(c), loc, _), _, None | Some((1, _)))
                    if span(part) == *loc
                        && !matches!(part, Ast::Group(_) | Ast::Repetition(_)) =>
                {
                    Some((*c, counted, folded))
                }
                _ => None,
            }
        };
        let mut common = 0;
        while let Some(k) = key(&arms[0], common) {
            if !arms.iter().all(|arm| key(arm, common) == Some(k)) {
                break;
            }
            common += 1;
        }
        if common > 0 {
            self.size -= common * (arms.len() - 1);
            self.steps.extend(arms[0].0.drain(..common));
            if common == 1
                && !matches!(arms[0].1[0], Ast::Repetition(_))
                && arms[0].0.is_empty()
                && arms[1..].iter().all(|arm| arm.0.len() == 1)
            {
                return Some(());
            }
            for arm in &mut arms[1..] {
                arm.0.drain(..common);
            }
            for arm in arms.iter_mut() {
                arm.1 = &arm.1[common..];
            }
        }
        if arms
            .iter()
            .all(|arm| arm.0.len() == 1 && key(arm, 0).is_some_and(|k| k.1.is_none()))
        {
            // All suffixes fit in one character class.
            self.size -= arms.len();
            let mut ranges: Vec<_> = arms
                .iter()
                .map(|arm| {
                    let c = key(arm, 0).unwrap().0;
                    (c, c)
                })
                .collect();
            ranges.sort_unstable();
            ranges.dedup();
            let rune = self.set(ranges.into_iter(), false);
            return self.emit(Step::Char(rune, pos, vec![]));
        }
        let mut choice = Branches {
            plain_exit: false,
            first: vec![],
            nullable: false,
            tail: vec![],
        };
        let mut count = 0;
        let mut i = 0;
        while i < arms.len() {
            let mut end = i + 1;
            let paths = if arms[i].0.is_empty() {
                while end < arms.len() && arms[end].0.is_empty() {
                    end += 1;
                }
                if i == 0 && end == arms.len() {
                    return self.emit(Step::Nop);
                }
                self.size += 1;
                self.paths(&[])?
            } else {
                // Only adjacent arms can factor together, as in aa|ab|b.
                if let Some(k) = key(&arms[i], 0) {
                    while end < arms.len() && key(&arms[end], 0) == Some(k) {
                        end += 1;
                    }
                }
                if end == i + 1 {
                    self.paths(&arms[i].0)?
                } else {
                    let at = self.steps.len();
                    self.factor(&mut arms[i..end], flags, pos.clone())?;
                    let paths = self.paths(&self.steps[at..])?;
                    self.steps.truncate(at);
                    paths
                }
            };
            if choice.nullable && paths.nullable {
                return None;
            }
            choice.plain_exit |= paths.plain_exit;
            choice.nullable |= paths.nullable;
            choice.first.extend(paths.first);
            choice.tail.extend(paths.tail);
            count += 1;
            i = end;
        }
        // N arms use N-1 alternation instructions, including emit.
        self.size += count - 2;
        self.emit(Step::Choice(choice))
    }

    fn repeat(&mut self, expr: &Ast, r: &ast::Repetition, flags: &mut Flags) -> Option<()> {
        let (mut min, mut max) = match r.op.kind {
            Rep::ZeroOrMore => (0, None),
            Rep::ZeroOrOne => (0, Some(1)),
            Rep::OneOrMore => (1, None),
            Rep::Range(Range::Exactly(n)) => (n, Some(n)),
            Rep::Range(Range::Bounded(a, b)) => (a, Some(b)),
            Rep::Range(Range::AtLeast(n)) => (n, None),
        };
        if max == Some(0) {
            return self.emit(Step::Nop);
        }
        let (at, before) = (self.steps.len(), self.size);
        let mut plain_exit = false;
        let mut body = &*r.ast;
        if let Some((chain, part, mut local)) = loops::Chain::parse(expr, *flags) {
            self.visit(part, &mut local)?;
            body = part;
            let block = &self.steps[at..];
            if matches!(block, [Step::Nop]) {
                return Some(());
            }
            if !chain.deterministic(block, false) {
                return None;
            }
            plain_exit = !chain.deterministic(block, true);
            min = u32::from(chain.mandatory());
            max = if chain.loops() { None } else { Some(1) };
            self.size += chain.cost() - 1;
        } else {
            self.visit(&r.ast, flags)?;
            let cost = self.size - before;
            self.size = before + cost * (max.unwrap_or(min.max(1)) as usize);
        }
        if matches!(&self.steps[at..], [Step::Nop]) && min <= 1 && max.is_none_or(|n| n <= 1) {
            return Some(());
        }
        if self.size >= 1000 {
            return None;
        }
        if max == Some(1) && min == 1 {
            return Some(());
        }
        let block = &self.steps[at..];
        let marker = block
            .iter()
            .position(|s| matches!(s, Step::Char(Rune::Surrogate(_), ..)));
        // All mandatory copies of a marked block must fit in the
        // literal prefix. Otherwise the second marker stays unreachable.
        if marker.is_some()
            && min > 1
            && block.iter().any(|s| {
                !matches!(s, Step::Char(Rune::Literal(c), ..) if *c != '�')
                    && !matches!(s, Step::Char(Rune::Surrogate(_), ..))
            })
        {
            return None;
        }
        let mut paths = self.paths(block)?;
        if max != Some(1)
            && paths.plain_exit
            && (max != Some(min) || matches!(block.first(), Some(Step::Choice(_))))
        {
            // At least one copy exits directly into a loop or a choice
            // between optional copies, or the next copy begins with one.
            return None;
        }
        if max != Some(1) && self.conflict(&paths.tail, &paths.first) {
            return None;
        }
        if max == Some(min) {
            return Some(());
        }
        if paths.nullable {
            return None;
        }
        if min == 0 {
            self.steps.truncate(at);
        } else if let Some(index) = marker {
            // Go encodes only the mandatory copies. Extra iterations
            // would need an actual surrogate, impossible in UTF-8. Keep
            // the group's syntax and constrain its quantifiers only if
            // we actually rewrite the mandatory marker in the prefix.
            let Step::Char(_, _, limits) = &mut self.steps[at + index] else {
                return None;
            };
            let mut node = expr;
            while !std::ptr::eq(node, body) {
                match node {
                    Ast::Repetition(rep) => {
                        limits.push(Edit {
                            pos: rep.ast.span().end.offset..rep.span.end.offset,
                            replacement: if min == 1 {
                                String::new()
                            } else {
                                format!("{{{min}}}")
                            },
                        });
                        node = &rep.ast;
                    }
                    Ast::Group(g) => node = &g.ast,
                    _ => return None,
                }
            }
        }
        self.size += max.map_or(0, |n| n - min - 1) as usize;
        paths.nullable = true;
        paths.plain_exit |= plain_exit;
        self.emit(Step::Choice(paths))
    }

    fn rune(&mut self, expr: &Ast, flags: Flags) -> Option<()> {
        let pos = span(expr);
        let text = &self.source[pos.clone()];
        let rune = if let Some(&(_, value)) = self
            .markers
            .get(self.markers.partition_point(|&(p, _)| p < pos.start))
            .filter(|&&(p, _)| p < pos.end)
        {
            Rune::Surrogate(value)
        } else if text.contains(r"[^\p{Any}]") {
            Rune::Unknown
        } else {
            let h = TranslatorBuilder::new()
                .case_insensitive(flags.fold)
                .dot_matches_new_line(flags.dot)
                .build()
                .translate(self.source, expr)
                .ok()?;
            match h.kind() {
                HirKind::Literal(l) => {
                    Rune::Literal(std::str::from_utf8(&l.0).ok()?.chars().next()?)
                }
                HirKind::Class(Class::Unicode(class)) => {
                    let surrogate = text.contains("[^")
                        || text.contains(r"\P")
                        || text.contains(r"\p{C}")
                        || text.contains(r"\p{Any}")
                        || text.contains(r"\p{Assigned}")
                        || text == "."
                        || class
                            .ranges()
                            .iter()
                            .any(|r| r.start() <= '\u{d7ff}' && r.end() >= '\u{e000}');
                    self.set(
                        class.ranges().iter().map(|r| (r.start(), r.end())),
                        surrogate,
                    )
                }
                _ => Rune::Unknown,
            }
        };
        self.emit(Step::Char(rune, pos, vec![]))
    }

    fn set(
        &mut self,
        ranges: impl ExactSizeIterator<Item = (char, char)>,
        surrogate: bool,
    ) -> Rune {
        // Exhausting the budget only affects decisions involving this
        // class. A long sequence with no choice still has a literal prefix.
        let Some(left) = self.ranges_left.checked_sub(ranges.len()) else {
            return Rune::Unknown;
        };
        self.ranges_left = left;
        self.sets.push(Set {
            ranges: ranges.collect(),
            surrogate,
        });
        Rune::Set(self.sets.len() - 1)
    }

    fn overlap(&self, a: Rune, b: Rune) -> bool {
        use Rune::*;
        match (a, b) {
            (Unknown, _) | (_, Unknown) => true,
            (Literal(a), Literal(b)) => a == b,
            (Surrogate(a), Surrogate(b)) => a == b,
            (Surrogate(_), Set(i)) | (Set(i), Surrogate(_)) => self.sets[i].surrogate,
            (Literal(c), Set(i)) | (Set(i), Literal(c)) => {
                let ranges = &self.sets[i].ranges;
                ranges
                    .get(ranges.partition_point(|&(_, h)| h < c))
                    .is_some_and(|&(l, _)| l <= c)
            }
            (Set(i), Set(j)) => {
                let (a, b) = (&self.sets[i], &self.sets[j]);
                if a.surrogate && b.surrogate {
                    return true;
                }
                // Unicode properties contain hundreds of ranges. Walk both
                // lists in order instead of comparing their Cartesian product.
                let (mut left, mut right) = (&a.ranges[..], &b.ranges[..]);
                while let (Some(&(l, h)), Some(&(x, y))) = (left.first(), right.first()) {
                    if h < x {
                        left = &left[1..];
                    } else if y < l {
                        right = &right[1..];
                    } else {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn conflict(&self, left: &[Rune], right: &[Rune]) -> bool {
        left.iter()
            .any(|&a| right.iter().any(|&b| self.overlap(a, b)))
    }

    // Walk a concatenation backwards. At each choice the first rune must
    // select a unique arm. Keep constraints on the unknown continuation
    // until the enclosing repetition or concatenation provides it.
    fn paths(&self, steps: &[Step]) -> Option<Branches> {
        let mut next = Branches {
            plain_exit: false,
            first: vec![],
            nullable: true,
            tail: vec![],
        };
        for (i, step) in steps.iter().enumerate().rev() {
            match step {
                Step::Char(c, ..) => {
                    next.first.clear();
                    next.first.push(*c);
                    next.nullable = false;
                }
                Step::Choice(arms) => {
                    if arms.plain_exit {
                        match steps.get(i + 1) {
                            Some(Step::Choice(_)) => return None,
                            None => next.plain_exit = true,
                            _ => {}
                        }
                    }
                    if self.conflict(&arms.tail, &next.first) {
                        return None;
                    }
                    if next.nullable {
                        next.tail.extend_from_slice(&arms.tail);
                        if arms.nullable {
                            next.tail.extend_from_slice(&arms.first);
                        }
                    }
                    if !arms.nullable {
                        next.first.clear();
                        next.nullable = false;
                    }
                    for &c in &arms.first {
                        if next.first.iter().any(|&other| self.overlap(other, c)) {
                            return None;
                        }
                        next.first.push(c);
                    }
                }
                _ => {}
            }
        }
        Some(next)
    }

    fn one_pass(&self) -> bool {
        matches!(self.steps.first(), Some(Step::Start))
            && !matches!(self.steps.last(), Some(Step::Assertion | Step::Start))
            && (matches!(self.steps.last(), Some(Step::End))
                || !self.steps.iter().any(|s| matches!(s, Step::Choice(_))))
            && self.paths(&self.steps).is_some()
    }
}

pub(super) fn translate(out: String, markers: &[(usize, u32)]) -> Result<String> {
    match ast::parse::Parser::new().parse(&out) {
        Ok(ast) => rewrite(out, markers, ast),
        Err(e) if matches!(e.kind(), ast::ErrorKind::NestLimitExceeded(_)) => {
            super::depth::on_stack(|| {
                // Unlike general parsing this visitor descends into
                // syntactic groups, including noncapturing ones.
                let ast = ast::parse::ParserBuilder::new()
                    .nest_limit(1024)
                    .build()
                    .parse(&out)?;
                rewrite(out, markers, ast)
            })
        }
        Err(e) => Err(e.into()),
    }
}

fn rewrite(out: String, markers: &[(usize, u32)], ast: Ast) -> Result<String> {
    let mut program = Program {
        source: &out,
        sets: Vec::new(),
        // Limit retained class data to one MiB per analysis.
        ranges_left: (1 << 20) / std::mem::size_of::<(char, char)>(),
        markers,
        steps: Vec::new(),
        size: 2,
    };
    if program.visit(&ast, &mut Flags::default()).is_none() || !program.one_pass() {
        return Ok(out);
    }
    let mut edits = Vec::new();
    for step in program
        .steps
        .into_iter()
        .skip(1)
        .skip_while(|s| matches!(s, Step::Nop))
    {
        match step {
            Step::Char(Rune::Surrogate(_), pos, limits) => {
                edits.push(Edit {
                    pos,
                    replacement: "�".into(),
                });
                edits.extend(limits);
            }
            Step::Char(Rune::Literal(c), ..) if c != '�' => (),
            _ => break,
        }
    }
    if edits.is_empty() {
        return Ok(out);
    }
    edits.sort_unstable_by_key(|edit| edit.pos.start);
    let mut start = 0;
    let mut result = String::with_capacity(out.len());
    for edit in edits {
        let Some(prefix) = out.get(start..edit.pos.start) else {
            return Ok(out);
        };
        result.push_str(prefix);
        result.push_str(&edit.replacement);
        start = edit.pos.end;
    }
    result.push_str(&out[start..]);
    Ok(result)
}
