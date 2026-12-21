//! The embedded catalogs and what their messages take, for the tests that
//! keep both languages in step and the app's uses of [`t!`](crate::t)
//! inside them.

use std::collections::{BTreeMap, BTreeSet};

use fluent_syntax::ast::{Entry, Expression, InlineExpression, Pattern, PatternElement};
use fluent_syntax::parser;

use crate::Lang;

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/catalog.rs"));
}

/// The catalog files of `lang`: file name and text.
#[must_use]
pub fn sources(lang: Lang) -> &'static [(&'static str, &'static str)] {
    match lang {
        Lang::En => embedded::EN,
        Lang::Es => embedded::ES,
    }
}

/// A problem in a catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The catalog file.
    pub file: String,
    /// What is wrong.
    pub what: String,
}

/// Every message of `lang` with the variables it reads, and the problems
/// found while reading them (syntax errors, a message defined twice, a
/// message without a value).
#[must_use]
pub fn messages(lang: Lang) -> (BTreeMap<String, BTreeSet<String>>, Vec<Problem>) {
    let mut messages = BTreeMap::new();
    let mut problems = Vec::new();
    for (file, source) in sources(lang) {
        let resource = match parser::parse(*source) {
            Ok(resource) => resource,
            Err((resource, errors)) => {
                for error in errors {
                    problems.push(Problem {
                        file: (*file).to_owned(),
                        what: format!("syntax error: {error:?}"),
                    });
                }
                resource
            }
        };
        for entry in resource.body {
            let Entry::Message(message) = entry else {
                continue;
            };
            let id = message.id.name.to_owned();
            let Some(value) = message.value else {
                problems.push(Problem {
                    file: (*file).to_owned(),
                    what: format!("{id} has no value"),
                });
                continue;
            };
            let mut vars = BTreeSet::new();
            pattern_vars(&value, &mut vars);
            if messages.insert(id.clone(), vars).is_some() {
                problems.push(Problem {
                    file: (*file).to_owned(),
                    what: format!("{id} is defined twice"),
                });
            }
        }
    }
    (messages, problems)
}

/// The text every message of `lang` can show: each pattern's literal
/// text, variants included.
#[must_use]
pub fn texts(lang: Lang) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (_, source) in sources(lang) {
        let resource = match parser::parse(*source) {
            Ok(resource) | Err((resource, _)) => resource,
        };
        for entry in resource.body {
            if let Entry::Message(message) = entry
                && let Some(value) = message.value
            {
                let mut text = Vec::new();
                pattern_text(&value, &mut text);
                for piece in text {
                    out.push((message.id.name.to_owned(), piece));
                }
            }
        }
    }
    out
}

fn pattern_vars(pattern: &Pattern<&str>, vars: &mut BTreeSet<String>) {
    for element in &pattern.elements {
        if let PatternElement::Placeable { expression } = element {
            expression_vars(expression, vars);
        }
    }
}

fn expression_vars(expression: &Expression<&str>, vars: &mut BTreeSet<String>) {
    match expression {
        Expression::Select { selector, variants } => {
            inline_vars(selector, vars);
            for variant in variants {
                pattern_vars(&variant.value, vars);
            }
        }
        Expression::Inline(inline) => inline_vars(inline, vars),
    }
}

fn inline_vars(inline: &InlineExpression<&str>, vars: &mut BTreeSet<String>) {
    match inline {
        InlineExpression::VariableReference { id } => {
            vars.insert(id.name.to_owned());
        }
        InlineExpression::Placeable { expression } => expression_vars(expression, vars),
        InlineExpression::FunctionReference { arguments, .. } => {
            for argument in &arguments.positional {
                inline_vars(argument, vars);
            }
        }
        InlineExpression::StringLiteral { .. }
        | InlineExpression::NumberLiteral { .. }
        | InlineExpression::MessageReference { .. }
        | InlineExpression::TermReference { .. } => {}
    }
}

fn pattern_text(pattern: &Pattern<&str>, out: &mut Vec<String>) {
    for element in &pattern.elements {
        match element {
            PatternElement::TextElement { value } => out.push((*value).to_owned()),
            PatternElement::Placeable { expression } => expression_text(expression, out),
        }
    }
}

fn expression_text(expression: &Expression<&str>, out: &mut Vec<String>) {
    match expression {
        Expression::Select { variants, .. } => {
            for variant in variants {
                pattern_text(&variant.value, out);
            }
        }
        Expression::Inline(InlineExpression::StringLiteral { value }) => {
            out.push((*value).to_owned());
        }
        Expression::Inline(InlineExpression::Placeable { expression }) => {
            expression_text(expression, out);
        }
        Expression::Inline(_) => {}
    }
}
