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

// Go factors alternatives before simplifying repetitions. Keep the
// original form and effective flags even when the compiled runes match.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Plain(bool),
    Fixed(u32, bool, bool),
    Opaque,
}

enum Step {
    Start,
    End,
    Nop,
    Zero(Option<(char, bool, bool)>),
    Capture,
    Assertion,
    Char(Rune, Span<usize>, Vec<Edit>, Form),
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

#[derive(PartialEq, Eq)]
struct Set {
    // Include non-scalar code points when Go combines singleton
    // surrogate alternatives into a class.
    ranges: Box<[(u32, u32)]>,
    wildcard: bool,
}
impl Set {
    // A standalone class is simplified at the end of a group or
    // alternative. The same class followed by a literal keeps its class
    // opcode and cannot factor with a dot, even if the ranges coincide.
    fn simplify_wildcard(&mut self, folded: &mut bool) {
        if matches!(*self.ranges, [(0, 0x10ffff)] | [(0, 9), (11, 0x10ffff)]) {
            self.wildcard = true;
            *folded = false;
        }
    }

    fn contains(&self, c: u32) -> bool {
        self.ranges
            .get(self.ranges.partition_point(|&(_, h)| h < c))
            .is_some_and(|&(l, _)| l <= c)
    }

    fn fold_pair(&self) -> bool {
        use regex_syntax::hir::{ClassUnicode, ClassUnicodeRange};
        let left = match *self.ranges {
            [(a, b), (c, d)] if a == b && c == d => a,
            [(a, b)] if a + 1 == b => a,
            _ => return false,
        };
        let Some(left) = char::from_u32(left) else {
            return false;
        };
        let mut class = ClassUnicode::new([ClassUnicodeRange::new(left, left)]);
        class.case_fold_simple();
        class
            .iter()
            .map(|r| (r.start() as u32, r.end() as u32))
            .eq(self.ranges.iter().copied())
    }
}

struct Program<'a> {
    sets: Vec<Set>,
    ranges_left: usize,
    steps_left: usize,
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
        self.steps_left = self.steps_left.checked_sub(1)?;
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
                    let at = self.steps.len();
                    self.visit(&g.ast, &mut local)?;
                    self.clean_class(at);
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
            Ast::Literal(l) if !flags.fold => self.emit(Step::Char(
                Rune::Literal(l.c),
                span(expr),
                vec![],
                Form::Plain(false),
            )),
            _ => self.rune(expr, *flags),
        }
    }

    fn clean_class(&mut self, at: usize) {
        if let [Step::Char(Rune::Set(i), _, _, Form::Plain(folded))] = &mut self.steps[at..] {
            self.sets[*i].simplify_wildcard(folded);
        }
    }

    // Go factors a common literal prefix before testing whether a single
    // input character can select the branch. For a|aa the suffix is |a,
    // so its first set must also be disjoint from the following atom.
    fn alternatives(&mut self, a: &ast::Alternation, flags: &mut Flags) -> Option<()> {
        // Check each arm independently. Shared instructions are charged
        // only once after factoring, before enforcing the program limit.
        let mut combined = self.size;
        let mut arms = Vec::new();
        for branch in &a.asts {
            self.size = 0;
            let at = self.steps.len();
            self.visit(branch, flags)?;
            self.clean_class(at);
            // Account for empty suffixes after factoring. Go coalesces
            // adjacent empty alternatives into one instruction.
            if matches!(self.steps[at..], [Step::Nop]) {
                self.steps.pop();
                self.size -= 1;
            }
            combined += self.size;
            arms.push(self.steps.split_off(at));
            if arms.len() >= 1000 {
                return None;
            }
        }
        self.size = combined;
        if arms.len() < 2 {
            return None;
        }
        // Before looking for common prefixes, the Go parser merges
        // adjacent single characters. Thus b|a|ab is [ab]|ab.
        let pos = a.span.start.offset..a.span.end.offset;
        let mut merged = Vec::new();
        let mut i = 0;
        while i < arms.len() {
            let mut end = i + 1;
            if Self::singleton(&arms[i]).is_some() {
                while end < arms.len() && Self::singleton(&arms[end]).is_some() {
                    end += 1;
                }
            }
            if end == i + 1 {
                merged.push(std::mem::take(&mut arms[i]));
            } else {
                merged.push(vec![self.collapse(&mut arms[i..end], pos.clone())?]);
            }
            i = end;
        }
        if merged.len() == 1 {
            self.steps.append(&mut merged[0]);
        } else {
            self.factor(&mut merged, pos)?;
        }
        (self.size < 1000).then_some(())
    }

    fn singleton(steps: &[Step]) -> Option<Rune> {
        match steps {
            [Step::Char(r, .., Form::Plain(_))] => Some(*r),
            _ => None,
        }
    }

    fn collapse(&mut self, arms: &mut [Vec<Step>], pos: Span<usize>) -> Option<Step> {
        let run: Vec<_> = arms
            .iter()
            .map(|arm| Self::singleton(arm))
            .collect::<Option<_>>()?;
        self.size -= arms.len() - 1;
        let rune = self.union(&run);
        if matches!(rune, Rune::Literal(_) | Rune::Surrogate(_)) {
            Self::share_markers(arms, 1);
            arms[0].pop()
        } else {
            let mut folded = matches!(&arms[0][0], Step::Char(.., Form::Plain(true)));
            if let Rune::Set(i) = rune {
                self.sets[i].simplify_wildcard(&mut folded);
            }
            Some(Step::Char(rune, pos, vec![], Form::Plain(folded)))
        }
    }

    // Factoring leaves only one instruction. If it is part of the
    // converted literal prefix, rewrite the corresponding source span in
    // every branch, including spans from earlier factorizations.
    fn share_markers(arms: &mut [Vec<Step>], count: usize) {
        let (first, others) = arms.split_first_mut().unwrap();
        for (i, step) in first.iter_mut().take(count).enumerate() {
            if let Step::Char(Rune::Surrogate(_), _, edits, _) = step {
                for arm in others.iter_mut() {
                    if let Step::Char(_, pos, other, _) = &mut arm[i] {
                        edits.push(Edit {
                            pos: pos.clone(),
                            replacement: "�".into(),
                        });
                        edits.append(other);
                    }
                }
            }
        }
    }

    fn union(&mut self, run: &[Rune]) -> Rune {
        if run.iter().all(|&r| r == run[0]) {
            return run[0];
        }
        let mut ranges = Vec::new();
        for &rune in run {
            match rune {
                Rune::Literal(c) => ranges.push((c as u32, c as u32)),
                Rune::Surrogate(c) => ranges.push((c, c)),
                Rune::Set(i) => {
                    ranges.extend_from_slice(&self.sets[i].ranges);
                }
                Rune::Unknown => return Rune::Unknown,
            }
        }
        self.set(ranges)
    }

    fn same(&self, a: &Step, b: &Step) -> bool {
        match (a, b) {
            (Step::Zero(Some(a)), Step::Zero(Some(b))) => a == b,
            (Step::Char(left, _, _, f), Step::Char(right, _, _, g))
                if f == g && *f != Form::Opaque =>
            {
                match (left, right) {
                    (Rune::Set(i), Rune::Set(j)) => self.sets[*i] == self.sets[*j],
                    (Rune::Unknown, _) => false,
                    _ => left == right,
                }
            }
            _ => false,
        }
    }

    fn factor(&mut self, arms: &mut [Vec<Step>], pos: Span<usize>) -> Option<()> {
        let mut common = 0;
        while let Some(first) = arms[0].get(common) {
            if !arms[1..]
                .iter()
                .all(|arm| arm.get(common).is_some_and(|s| self.same(first, s)))
            {
                break;
            }
            // A fixed repeat can stand for multiple rune instructions.
            let cost = match first {
                Step::Char(_, _, _, Form::Fixed(n, ..)) => *n as usize,
                _ => 1,
            };
            self.size -= cost * (arms.len() - 1);
            common += 1;
        }
        if common > 0 {
            Self::share_markers(arms, common);
            self.steps.extend(arms[0].drain(..common));
            for arm in &mut arms[1..] {
                arm.drain(..common);
            }
        }
        if arms.iter().all(|arm| Self::singleton(arm).is_some()) {
            let step = self.collapse(arms, pos)?;
            self.steps.push(step);
            return Some(());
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
            let paths = if arms[i].is_empty() {
                while end < arms.len() && arms[end].is_empty() {
                    end += 1;
                }
                if i == 0 && end == arms.len() {
                    self.size += 1;
                    self.steps.push(Step::Nop);
                    return Some(());
                }
                self.size += 1;
                self.paths(&[])?
            } else {
                // Only adjacent arms can factor together, as in aa|ab|b.
                while end < arms.len()
                    && arms[end].first().is_some_and(|s| self.same(&arms[i][0], s))
                {
                    end += 1;
                }
                if end == i + 1 {
                    self.paths(&arms[i])?
                } else {
                    let at = self.steps.len();
                    self.factor(&mut arms[i..end], pos.clone())?;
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
        self.size += count - 1;
        self.steps.push(Step::Choice(choice));
        Some(())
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
            let key = match &*r.ast {
                Ast::Literal(l) => Some((l.c, flags.fold, r.greedy != flags.swap)),
                _ => None,
            };
            return self.emit(Step::Zero(key));
        }
        let (at, before) = (self.steps.len(), self.size);
        let mut plain_exit = false;
        let mut body = &*r.ast;
        if let Some((chain, part, mut local)) = loops::Chain::parse(expr, *flags) {
            self.visit(part, &mut local)?;
            body = part;
            let block = &self.steps[at..];
            if matches!(block, [Step::Nop | Step::Zero(_)]) {
                self.steps[at] = Step::Zero(None);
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
        if matches!(&self.steps[at..], [Step::Nop | Step::Zero(_)]) {
            // A quantified empty branch is not a syntactically empty
            // alternative, even when simplification produces a Nop.
            self.steps[at] = Step::Zero(None);
            if min <= 1 && max.is_none_or(|n| n <= 1) {
                return Some(());
            }
        }
        if self.size >= 1000 {
            return None;
        }
        let single = self.steps.len() == at + 1;
        if let Some(Step::Char(_, _, _, form)) = self.steps.get_mut(at) {
            *form = match *form {
                Form::Plain(folded) if single && max == Some(min) => {
                    Form::Fixed(min, r.greedy != flags.swap, folded)
                }
                _ => Form::Opaque,
            };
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
            let Step::Char(_, _, limits, _) = &mut self.steps[at + index] else {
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
                    let mut ranges: Vec<_> = class
                        .ranges()
                        .iter()
                        .map(|r| (r.start() as u32, r.end() as u32))
                        .collect();
                    if surrogate {
                        ranges.push((0xd800, 0xdfff));
                    }
                    self.set(ranges)
                }
                _ => Rune::Unknown,
            }
        };
        // Go clears FoldCase on singleton classes, but sets it when
        // a bracket class represents a complete two-rune fold cycle.
        let folded = match rune {
            Rune::Literal(_) => flags.fold && matches!(expr, Ast::Literal(_)),
            Rune::Surrogate(_) => flags.fold && text == super::SURROGATE,
            Rune::Set(i) if matches!(expr, Ast::Dot(_)) => {
                self.sets[i].wildcard = true;
                false
            }
            Rune::Set(i) => flags.fold || self.sets[i].fold_pair(),
            Rune::Unknown => false,
        };
        self.emit(Step::Char(rune, pos, vec![], Form::Plain(folded)))
    }

    fn set(&mut self, mut ranges: Vec<(u32, u32)>) -> Rune {
        ranges.sort_unstable();
        let mut n = 0;
        for i in 0..ranges.len() {
            let (lo, hi) = ranges[i];
            if n > 0 && ranges[n - 1].1 + 1 >= lo {
                ranges[n - 1].1 = ranges[n - 1].1.max(hi);
            } else {
                ranges[n] = (lo, hi);
                n += 1;
            }
        }
        ranges.truncate(n);
        // Exhausting the budget only affects decisions involving this
        // class. A long sequence with no choice still has a literal prefix.
        let Some(left) = self.ranges_left.checked_sub(ranges.len()) else {
            return Rune::Unknown;
        };
        self.ranges_left = left;
        self.sets.push(Set {
            ranges: ranges.into_boxed_slice(),
            wildcard: false,
        });
        Rune::Set(self.sets.len() - 1)
    }

    fn overlap(&self, a: Rune, b: Rune) -> bool {
        use Rune::*;
        match (a, b) {
            (Unknown, _) | (_, Unknown) => true,
            (Literal(a), Literal(b)) => a == b,
            (Surrogate(a), Surrogate(b)) => a == b,
            (Surrogate(c), Set(i)) | (Set(i), Surrogate(c)) => self.sets[i].contains(c),
            (Literal(c), Set(i)) | (Set(i), Literal(c)) => self.sets[i].contains(c as u32),
            (Set(i), Set(j)) => {
                let (a, b) = (&self.sets[i], &self.sets[j]);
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
        // Bound work before merging duplicate alternatives.
        steps_left: 8192,
        // Limit retained class data to one MiB per analysis.
        ranges_left: (1 << 20) / std::mem::size_of::<(u32, u32)>(),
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
        .skip_while(|s| matches!(s, Step::Nop | Step::Zero(_)))
    {
        match step {
            Step::Char(Rune::Surrogate(_), pos, limits, _) => {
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
