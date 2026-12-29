//! Go's anchored one-pass matcher converts only its leading literal
//! instructions to UTF-8. A surrogate there becomes U+FFFD. Elsewhere
//! the same code point cannot match valid UTF-8. Inspect the syntax before
//! HIR simplification can discard empty groups or collapse character sets.
use anyhow::Result;
use regex_syntax::{
    ast::{self, Ast, Flag, RepetitionKind as Rep, RepetitionRange as Range},
    hir::{Class, HirKind, translate::TranslatorBuilder},
};
use std::ops::Range as Span;

#[derive(Clone, Copy, Default)]
struct Flags {
    fold: bool,
    multi: bool,
    dot: bool,
}
impl Flags {
    fn set(&mut self, flags: &ast::Flags) {
        self.fold = flags.flag_state(Flag::CaseInsensitive).unwrap_or(self.fold);
        self.multi = flags.flag_state(Flag::MultiLine).unwrap_or(self.multi);
        self.dot = flags
            .flag_state(Flag::DotMatchesNewLine)
            .unwrap_or(self.dot);
    }
}

#[derive(Clone, Copy)]
enum Rune {
    Literal(char),
    Surrogate(u32),
    // Retain sorted, disjoint ranges (including case folds).
    Set(usize),
    Unknown,
}

enum Step {
    Start,
    End,
    Nop,
    Capture,
    Assertion,
    Char(Rune, Span<usize>, usize),
    // One optional path, or several disjoint nonempty alternatives.
    Choice(Vec<Rune>, bool),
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
                self.emit(Step::Char(Rune::Literal(l.c), span(expr), 1))
            }
            _ => self.rune(expr, *flags),
        }
    }

    // Go factors a common literal prefix before testing whether a single
    // input character can select the branch. For a|aa the suffix is |a,
    // so its first set must also be disjoint from the following atom.
    fn alternatives(&mut self, a: &ast::Alternation, flags: &mut Flags) -> Option<()> {
        fn atom(part: &Ast) -> &Ast {
            match part {
                Ast::Repetition(r) => &r.ast,
                _ => part,
            }
        }
        let mut arms = Vec::new();
        let counted = |part: &Ast| match part {
            Ast::Repetition(r) => Some(r.greedy),
            _ => None,
        };
        if a.asts.len() < 2 {
            return None;
        }
        for branch in &a.asts {
            let parts = match branch {
                Ast::Concat(c) => c.asts.as_slice(),
                _ => std::slice::from_ref(branch),
            };
            let (at, before) = (self.steps.len(), self.size);
            self.visit(branch, flags)?;
            let arm = self.steps.split_off(at);
            if parts.len() != arm.len()
                || self.size - before != arm.len()
                || !arm.iter().all(|step| matches!(step, Step::Char(..)))
            {
                return None;
            }
            // Go factors before simplifying repetitions. A literal and a
            // counted copy of that literal cannot share the same prefix.
            for part in parts {
                if matches!(atom(part), Ast::Group(_) | Ast::Repetition(_)) {
                    return None;
                }
            }
            arms.push((arm, parts));
        }
        // A singleton bracket class clears Go's FoldCase flag. For
        // example, under (?i), 3x and [3]b cannot factor out the 3.
        let folded = |part: &Ast| flags.fold && matches!(atom(part), Ast::Literal(_));
        let mut common = 0;
        while let Some(Step::Char(Rune::Literal(c), ..)) = arms[0].0.get(common) {
            if *c == '�'
                || !arms.iter().all(|(arm, parts)| {
                    matches!(arm.get(common), Some(Step::Char(Rune::Literal(d),..)) if c == d)
                        && counted(&parts[common]) == counted(&arms[0].1[common])
                        && folded(&parts[common]) == folded(&arms[0].1[common])
                })
            {
                break;
            }
            common += 1;
        }
        let mut first = Vec::new();
        let mut optional = false;
        let mut previous_empty = false;
        for (arm, _) in &arms {
            if let Some(Step::Char(rune, ..)) = arm.get(common) {
                first.push(*rune);
                previous_empty = false;
            } else if !previous_empty {
                // Only adjacent empty suffixes collapse into one Nop.
                // Two separate paths to the end make the choice ambiguous.
                if optional {
                    return None;
                }
                optional = true;
                previous_empty = true;
            }
        }
        self.size -= common * (arms.len() - 1);
        let single = arms
            .iter()
            .all(|(arm, parts)| arm.len() == common + 1 && counted(&parts[common]).is_none());
        self.steps.extend(arms[0].0.drain(..common));
        if first.is_empty() {
            // a|a merges into one character during parsing. For ab|ab,
            // factoring the common literal leaves a trailing empty match.
            return if common == 1 && counted(&arms[0].1[0]).is_none() {
                Some(())
            } else {
                self.emit(Step::Nop)
            };
        }
        if single && first.iter().all(|c| matches!(c, Rune::Literal(_))) {
            // A union of single characters is one class, not an alternation.
            self.size -= first.len();
            let mut ranges: Vec<_> = first
                .iter()
                .filter_map(|c| match *c {
                    Rune::Literal(c) => Some((c, c)),
                    _ => None,
                })
                .collect();
            ranges.sort_unstable();
            ranges.dedup();
            let rune = self.set(ranges.into_iter(), false);
            return self.emit(Step::Char(rune, a.span.start.offset..a.span.end.offset, 1));
        }
        // N arms use N-1 alternation instructions, including the one
        // emitted below. An empty suffix also needs its own instruction.
        self.size += first.len() + 2 * usize::from(optional) - 2;
        self.emit(Step::Choice(first, optional))
    }

    fn repeat(&mut self, expr: &Ast, r: &ast::Repetition, flags: &mut Flags) -> Option<()> {
        let (min, max) = match r.op.kind {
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
        self.visit(&r.ast, flags)?;
        let cost = self.size - before;
        self.size = before + cost * (max.unwrap_or(min.max(1)) as usize);
        if self.size >= 1000 {
            return None;
        }
        if max == Some(min) {
            // A fixed literal run has just one source occurrence.
            if min > 1 {
                let block = &self.steps[at..];
                // One source edit affects every copy. All copies
                // must lie inside the same literal prefix.
                if block.iter().any(|s| !matches!(s, Step::Char(..)))
                    || (block
                        .iter()
                        .any(|s| matches!(s, Step::Char(Rune::Surrogate(_), ..)))
                        && block.iter().any(|s| {
                            !matches!(s, Step::Char(Rune::Literal(c), ..) if *c != '�')
                                && !matches!(s, Step::Char(Rune::Surrogate(_), ..))
                        }))
                {
                    return None;
                }
            }
            return Some(());
        }
        let [Step::Char(first, pos, copies)] = &mut self.steps[at..] else {
            return None;
        };
        let first = *first;
        if min == 0 {
            self.steps.truncate(at);
        } else if matches!(first, Rune::Surrogate(_)) {
            // Only the mandatory prefix of + is encoded as UTF-8.
            // Further copies remain unreachable on scalar input.
            *copies = cost * min as usize;
            *pos = span(expr);
        }
        self.size += max.map_or(0, |n| n - min - 1) as usize;
        self.emit(Step::Choice(vec![first], true))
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
        self.emit(Step::Char(rune, pos, 1))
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

    fn one_pass(&self) -> bool {
        let end = matches!(self.steps.last(), Some(Step::End));
        if !matches!(self.steps.first(), Some(Step::Start))
            || matches!(self.steps.last(), Some(Step::Assertion | Step::Start))
        {
            return false;
        }
        let mut next = Vec::new();
        for s in self.steps.iter().rev() {
            match s {
                Step::Char(c, ..) => {
                    next.clear();
                    next.push(*c);
                }
                Step::Choice(first, optional) if end => {
                    if !optional {
                        next.clear();
                    }
                    for c in first {
                        if next.iter().any(|&other| self.overlap(other, *c)) {
                            return false;
                        }
                        next.push(*c);
                    }
                }
                Step::Choice(..) => return false,
                _ => {}
            }
        }
        true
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
    let mut start = 0;
    let mut result = String::new();
    for step in program
        .steps
        .iter()
        .skip(1)
        .skip_while(|s| matches!(s, Step::Nop))
    {
        match step {
            Step::Char(Rune::Surrogate(_), pos, copies) => {
                use std::fmt::Write;
                result.push_str(&out[start..pos.start]);
                result.push('�');
                if *copies > 1 {
                    write!(result, "{{{copies}}}").unwrap();
                }
                start = pos.end;
            }
            Step::Char(Rune::Literal(c), ..) if *c != '�' => (),
            _ => break,
        }
    }
    if start == 0 {
        return Ok(out);
    }
    result.push_str(&out[start..]);
    Ok(result)
}
