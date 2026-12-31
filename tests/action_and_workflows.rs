//! Offline verification tests for Slice 1B.6 (`action.yml`, `.github/workflows/*.yml`,
//! `deny.toml`, and `secondchair init` workflow output).
//!
//! Uses only Rust `std` (plus workspace `toml` and `tempfile`) and minimal Unix
//! POSIX `sh`/`bash` subprocesses—no Python, no YAML crate, and no network access.

#[cfg(unix)]
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use secondchair::cli::init::{render_starter_repo_config, render_workflow};
use secondchair::cli::workflow::{
    DEFAULT_WORKFLOW_CRON, WORKFLOW_TEMPLATE_HEADER, WORKFLOW_TEMPLATE_VERSION,
    lint_workflow_and_config, scan_workflow, validate_managed_workflow,
};
use secondchair::config::RepoConfig;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunBlock {
    start_line: usize,
    body: String,
}

#[derive(Debug, Default, Clone)]
struct ActionStep {
    id: Option<String>,
    name: Option<String>,
    shell: Option<String>,
    working_directory: Option<String>,
    if_expr: Option<String>,
    run: Option<RunBlock>,
    env: BTreeMap<String, String>,
}

fn leading_spaces(line: &str) -> Result<usize, String> {
    let count = line.bytes().take_while(|&b| b == b' ').count();
    if line.as_bytes().get(count) == Some(&b'\t') {
        return Err(format!("unsupported tab indentation: {line:?}"));
    }
    Ok(count)
}

/// Strips a leading YAML sequence marker (`- `) and returns `(key_indent, rest, is_seq)`.
fn strip_seq_prefix(line: &str) -> Result<(usize, &str, bool), String> {
    let indent = leading_spaces(line)?;
    let trimmed = &line[indent..];
    if let Some(after_dash) = trimmed.strip_prefix("- ") {
        let extra = leading_spaces(after_dash)?;
        Ok((indent + 2 + extra, &after_dash[extra..], true))
    } else if trimmed == "-" {
        Ok((indent + 1, "", true))
    } else if trimmed.starts_with("-\t") {
        Err(format!("unsupported tab after sequence marker: {line:?}"))
    } else {
        Ok((indent, trimmed, false))
    }
}

/// Parses a YAML key-value mapping line (`key: value`, `"key": value`, `'key': value`, or `key:`).
///
/// Fails closed on unsupported or ambiguous mapping syntax (flow mappings `{...}`,
/// explicit keys `?`, merge keys `<<`, or backslash escapes in double-quoted keys).
fn split_mapping_key(rest: &str) -> Result<Option<(String, &str)>, String> {
    let trimmed = rest.trim_start_matches(' ');
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }
    if trimmed.starts_with('\t') {
        return Err(format!("unsupported tab indentation: {rest:?}"));
    }
    if trimmed.starts_with('{') {
        return Err(format!("unsupported YAML flow mapping: {rest:?}"));
    }
    if trimmed == "?" || trimmed.starts_with("? ") || trimmed.starts_with("?\t") {
        return Err(format!("unsupported explicit YAML mapping key: {rest:?}"));
    }

    let bytes = trimmed.as_bytes();
    if bytes[0] == b'"' {
        let mut i = 1usize;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    return Err(format!(
                        "unsupported escape sequence in double-quoted YAML key: {rest:?}"
                    ));
                }
                b'"' => {
                    let after_quote = &trimmed[i + 1..];
                    if let Some(after_colon) = after_quote.strip_prefix(':') {
                        if after_colon.is_empty()
                            || after_colon.starts_with(' ')
                            || after_colon.starts_with('\t')
                        {
                            let key = &trimmed[1..i];
                            if key == "<<" {
                                return Err(format!("unsupported YAML merge key: {rest:?}"));
                            }
                            return Ok(Some((key.to_owned(), after_colon.trim_start_matches(' '))));
                        }
                        return Err(format!(
                            "malformed double-quoted YAML mapping key: {rest:?}"
                        ));
                    }
                    // Quoted scalar list entry (e.g. `- "v*"`), not a mapping key.
                    return Ok(None);
                }
                _ => i += 1,
            }
        }
        return Err(format!("unterminated double-quoted YAML token: {rest:?}"));
    }

    if bytes[0] == b'\'' {
        let mut key = String::new();
        let mut i = 1usize;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    key.push('\'');
                    i += 2;
                    continue;
                }
                let after_quote = &trimmed[i + 1..];
                if let Some(after_colon) = after_quote.strip_prefix(':') {
                    if after_colon.is_empty()
                        || after_colon.starts_with(' ')
                        || after_colon.starts_with('\t')
                    {
                        if key == "<<" {
                            return Err(format!("unsupported YAML merge key: {rest:?}"));
                        }
                        return Ok(Some((key, after_colon.trim_start_matches(' '))));
                    }
                    return Err(format!(
                        "malformed single-quoted YAML mapping key: {rest:?}"
                    ));
                }
                // Quoted scalar list entry, not a mapping key.
                return Ok(None);
            }
            let ch = trimmed[i..].chars().next().unwrap();
            key.push(ch);
            i += ch.len_utf8();
        }
        return Err(format!("unterminated single-quoted YAML token: {rest:?}"));
    }

    let Some(colon) = (0..bytes.len()).find(|&idx| {
        bytes[idx] == b':' && (idx + 1 == bytes.len() || matches!(bytes[idx + 1], b' ' | b'\t'))
    }) else {
        return Ok(None);
    };
    let key = &trimmed[..colon];
    if key == "<<" {
        return Err(format!("unsupported YAML merge key: {rest:?}"));
    }
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Ok(None);
    }
    let after = &trimmed[colon + 1..];
    Ok(Some((key.to_owned(), after.trim_start_matches(' '))))
}

/// Returns `Some(explicit_indent_offset)` when `rhs` begins a YAML block scalar
/// (`|`, `|-`, `|+`, `>`, `>-`, `>+`, with optional digit and trailing `#` comment).
fn parse_block_scalar_header(rhs: &str) -> Option<Option<usize>> {
    let without_comment = strip_plain_yaml_comment(rhs);
    let bytes = without_comment.as_bytes();
    let (&first, rest) = bytes.split_first()?;
    if !matches!(first, b'|' | b'>') {
        return None;
    }
    let mut saw_chomp = false;
    let mut indent_num: Option<usize> = None;
    for &b in rest {
        match b {
            b'-' | b'+' if !saw_chomp => saw_chomp = true,
            b'1'..=b'9' if indent_num.is_none() => indent_num = Some(usize::from(b - b'0')),
            _ => return None,
        }
    }
    Some(indent_num)
}

/// Strips a YAML trailing comment (`#` at start or preceded by space/tab) from
/// an unquoted plain scalar or header line.
fn strip_plain_yaml_comment(text: &str) -> &str {
    let bytes = text.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t')) {
            return text[..i].trim_end_matches([' ', '\t']);
        }
    }
    text.trim_end_matches([' ', '\t'])
}

/// Consumes a YAML block scalar beginning on line `start_idx` (just after the
/// `key: |` header) and advances `start_idx` past the scalar body.
fn consume_block_scalar<'a>(
    lines: &[&'a str],
    idx: &mut usize,
    key_indent: usize,
    explicit_offset: Option<usize>,
) -> Vec<&'a str> {
    let mut content_indent: Option<usize> = explicit_offset.map(|off| key_indent + off);
    let mut raw_lines: Vec<&'a str> = Vec::new();
    while *idx < lines.len() {
        let candidate = lines[*idx];
        if candidate.trim().is_empty() {
            raw_lines.push("");
            *idx += 1;
            continue;
        }
        let ind = candidate.bytes().take_while(|&b| b == b' ').count();
        if ind <= key_indent {
            break;
        }
        let base = *content_indent.get_or_insert(ind);
        if ind < base {
            break;
        }
        raw_lines.push(&candidate[base..]);
        *idx += 1;
    }
    while raw_lines.last() == Some(&"") {
        raw_lines.pop();
    }
    raw_lines
}

/// Parses an inline (single- or multi-line plain or quoted) YAML `run:` scalar,
/// respecting YAML comments outside quotes while preserving `#` inside quotes
/// and unquoted `#` not preceded by whitespace.
fn consume_inline_run_scalar(
    lines: &[&str],
    idx: &mut usize,
    key_indent: usize,
    rhs: &str,
) -> Result<String, String> {
    let trimmed = rhs.trim_start_matches(' ');
    if matches!(trimmed.as_bytes().first(), Some(b'&' | b'*' | b'!')) {
        return Err(format!(
            "unsupported YAML anchor, alias, or tag in `run:` scalar: {rhs:?}"
        ));
    }

    if let Some(after_open) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut slice = after_open;
        let mut escaped = false;
        loop {
            for (pos, ch) in slice.char_indices() {
                if escaped {
                    out.push('\\');
                    out.push(ch);
                    escaped = false;
                    continue;
                }
                match ch {
                    '\\' => escaped = true,
                    '"' => {
                        let tail = slice[pos + 1..].trim_start_matches([' ', '\t']);
                        if !tail.is_empty() && !tail.starts_with('#') {
                            return Err(format!(
                                "unexpected trailing content after double-quoted `run:` scalar: {tail:?}"
                            ));
                        }
                        *idx += 1;
                        return Ok(out);
                    }
                    _ => out.push(ch),
                }
            }
            *idx += 1;
            if *idx >= lines.len() {
                return Err("unterminated double-quoted `run:` scalar".to_owned());
            }
            let next = lines[*idx];
            if !next.trim().is_empty() && leading_spaces(next)? <= key_indent {
                return Err("unterminated double-quoted `run:` scalar".to_owned());
            }
            out.push('\n');
            slice = next.trim_start_matches([' ', '\t']);
        }
    }

    if let Some(after_open) = trimmed.strip_prefix('\'') {
        let mut out = String::new();
        let mut slice = after_open;
        loop {
            let mut chars = slice.char_indices().peekable();
            while let Some((pos, ch)) = chars.next() {
                if ch == '\'' {
                    if chars.peek().is_some_and(|&(_, next_ch)| next_ch == '\'') {
                        chars.next();
                        out.push('\'');
                        continue;
                    }
                    let tail = slice[pos + 1..].trim_start_matches([' ', '\t']);
                    if !tail.is_empty() && !tail.starts_with('#') {
                        return Err(format!(
                            "unexpected trailing content after single-quoted `run:` scalar: {tail:?}"
                        ));
                    }
                    *idx += 1;
                    return Ok(out);
                }
                out.push(ch);
            }
            *idx += 1;
            if *idx >= lines.len() {
                return Err("unterminated single-quoted `run:` scalar".to_owned());
            }
            let next = lines[*idx];
            if !next.trim().is_empty() && leading_spaces(next)? <= key_indent {
                return Err("unterminated single-quoted `run:` scalar".to_owned());
            }
            out.push('\n');
            slice = next.trim_start_matches([' ', '\t']);
        }
    }

    let mut body_lines = Vec::new();
    let first = strip_plain_yaml_comment(trimmed);
    if !first.is_empty() {
        body_lines.push(first.to_owned());
    }
    *idx += 1;
    while *idx < lines.len() {
        let candidate = lines[*idx];
        if candidate.trim().is_empty() {
            break;
        }
        if leading_spaces(candidate)? <= key_indent {
            break;
        }
        let cleaned = strip_plain_yaml_comment(candidate.trim_start_matches([' ', '\t']));
        if !cleaned.is_empty() {
            body_lines.push(cleaned.to_owned());
        }
        *idx += 1;
    }
    Ok(body_lines.join("\n"))
}

/// Extracts every `run:` scalar block from a GitHub Actions YAML document.
///
/// Preserves shell `#` comments inside block scalars and quoted inline scalars
/// because GitHub Actions evaluates `${{ ... }}` expressions inside the parsed
/// command string, while ignoring YAML `#` comments outside scalars. Fails
/// closed on unsupported/ambiguous YAML syntax (tabs, flow mappings, explicit
/// or escaped keys, merge keys, anchors/aliases/tags).
fn extract_run_blocks(yaml: &str) -> Result<Vec<RunBlock>, String> {
    let lines: Vec<&str> = yaml.lines().map(|l| l.trim_end_matches('\r')).collect();
    let mut blocks = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        if line.trim().is_empty() {
            i += 1;
            continue;
        }
        let (key_indent, rest, _) = strip_seq_prefix(line)?;
        let Some((key, rhs)) = split_mapping_key(rest)? else {
            i += 1;
            continue;
        };
        if key != "run" {
            if let Some(explicit_offset) = parse_block_scalar_header(rhs) {
                i += 1;
                let _ = consume_block_scalar(&lines, &mut i, key_indent, explicit_offset);
                continue;
            }
            i += 1;
            continue;
        }
        let start_line = i + 1;
        if let Some(explicit_offset) = parse_block_scalar_header(rhs) {
            i += 1;
            let raw_lines = consume_block_scalar(&lines, &mut i, key_indent, explicit_offset);
            blocks.push(RunBlock {
                start_line,
                body: raw_lines.join("\n"),
            });
        } else {
            let body = consume_inline_run_scalar(&lines, &mut i, key_indent, rhs)?;
            blocks.push(RunBlock { start_line, body });
        }
    }

    Ok(blocks)
}

fn unquote_scalar(raw: &str) -> String {
    let trimmed = strip_plain_yaml_comment_aware(raw);
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn strip_plain_yaml_comment_aware(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        let quote = trimmed.as_bytes()[0];
        let bytes = trimmed.as_bytes();
        let mut i = 1usize;
        let mut escaped = false;
        while i < bytes.len() {
            if quote == b'"' && escaped {
                escaped = false;
                i += 1;
                continue;
            }
            if quote == b'"' && bytes[i] == b'\\' {
                escaped = true;
                i += 1;
                continue;
            }
            if bytes[i] == quote {
                if quote == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                return &trimmed[..=i];
            }
            i += 1;
        }
        trimmed
    } else {
        strip_plain_yaml_comment(trimmed)
    }
}

/// Parses the top-level `inputs:` keys declared in `action.yml`.
fn parse_action_input_names(yaml: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut in_inputs = false;
    let mut inputs_key_indent: Option<usize> = None;

    for raw in yaml.lines() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line).unwrap();
        if indent == 0 {
            in_inputs = line.starts_with("inputs:");
            inputs_key_indent = None;
            continue;
        }
        if !in_inputs {
            continue;
        }
        let target_indent = *inputs_key_indent.get_or_insert(indent);
        if indent == target_indent
            && let Some((key, _)) = split_mapping_key(&line[indent..]).unwrap()
        {
            names.insert(key);
        }
    }

    names
}

/// Parses composite `runs.steps` entries from `action.yml`.
fn parse_action_steps(yaml: &str) -> Vec<ActionStep> {
    let lines: Vec<&str> = yaml.lines().map(|l| l.trim_end_matches('\r')).collect();
    let mut steps = Vec::new();
    let mut steps_indent: Option<usize> = None;
    let mut current: Option<(usize, ActionStep)> = None;
    let mut in_env_indent: Option<usize> = None;
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line).unwrap();

        if steps_indent.is_none() {
            if let Some((key, rhs)) = split_mapping_key(&line[indent..]).unwrap()
                && key == "steps"
                && rhs.trim().is_empty()
            {
                steps_indent = Some(indent);
            }
            i += 1;
            continue;
        }
        let s_indent = steps_indent.unwrap();
        if indent <= s_indent {
            break;
        }

        let (key_indent, rest, is_seq) = strip_seq_prefix(line).unwrap();
        if is_seq {
            let matches_step_level = current.as_ref().is_none_or(|(lvl, _)| indent == *lvl);
            if matches_step_level {
                if let Some((_, finished)) = current.take() {
                    steps.push(finished);
                }
                current = Some((indent, ActionStep::default()));
                in_env_indent = None;
            }
        }

        if let Some(env_lvl) = in_env_indent
            && indent <= env_lvl
        {
            in_env_indent = None;
        }

        let Some((key, rhs)) = split_mapping_key(rest).unwrap() else {
            i += 1;
            continue;
        };
        let Some((step_dash_indent, ref mut step)) = current else {
            i += 1;
            continue;
        };

        if let Some(env_lvl) = in_env_indent
            && key_indent > env_lvl
        {
            step.env
                .insert(key, strip_plain_yaml_comment_aware(rhs).to_owned());
            i += 1;
            continue;
        }

        if key_indent > step_dash_indent {
            match key.as_str() {
                "id" => step.id = Some(unquote_scalar(rhs)),
                "name" => step.name = Some(unquote_scalar(rhs)),
                "shell" => step.shell = Some(unquote_scalar(rhs)),
                "working-directory" => step.working_directory = Some(unquote_scalar(rhs)),
                "if" => step.if_expr = Some(strip_plain_yaml_comment(rhs).to_owned()),
                "env" if rhs.trim().is_empty() => in_env_indent = Some(key_indent),
                "run" => {
                    let start_line = i + 1;
                    if let Some(explicit_offset) = parse_block_scalar_header(rhs) {
                        i += 1;
                        let raw_lines =
                            consume_block_scalar(&lines, &mut i, key_indent, explicit_offset);
                        step.run = Some(RunBlock {
                            start_line,
                            body: raw_lines.join("\n"),
                        });
                        continue;
                    }
                    let body = consume_inline_run_scalar(&lines, &mut i, key_indent, rhs).unwrap();
                    step.run = Some(RunBlock { start_line, body });
                    continue;
                }
                _ => {
                    if let Some(explicit_offset) = parse_block_scalar_header(rhs) {
                        i += 1;
                        let _ = consume_block_scalar(&lines, &mut i, key_indent, explicit_offset);
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    if let Some((_, finished)) = current {
        steps.push(finished);
    }
    steps
}

fn find_step<'a>(steps: &'a [ActionStep], id: &str) -> &'a ActionStep {
    steps
        .iter()
        .find(|s| s.id.as_deref() == Some(id))
        .unwrap_or_else(|| panic!("missing step `{id}` in action.yml"))
}

fn find_step_by_name<'a>(steps: &'a [ActionStep], name: &str) -> &'a ActionStep {
    steps
        .iter()
        .find(|s| s.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("missing step `{name}`"))
}

/// Extracts non-comment, whitespace-split command arguments from a shell
/// command snippet, stripping line-continuation backslashes.
fn shell_command_args(snippet: &str) -> Vec<String> {
    snippet
        .lines()
        .map(|raw| strip_plain_yaml_comment(raw.trim()))
        .filter(|line| !line.is_empty())
        .flat_map(|line| {
            let trimmed = line.strip_suffix('\\').unwrap_or(line).trim_end();
            trimmed
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}

fn assert_no_expressions_in_run_blocks(label: &str, yaml: &str) -> usize {
    let blocks = extract_run_blocks(yaml)
        .unwrap_or_else(|err| panic!("{label}: failed to parse YAML safely (fail-closed): {err}"));
    for block in &blocks {
        assert!(
            !block.body.contains("${{"),
            "{label} line {}: forbidden `${{{{` expression inside `run:` block:\n{}",
            block.start_line,
            block.body
        );
    }
    blocks.len()
}

fn workflow_files() -> Vec<PathBuf> {
    let dir = repo_root().join(".github").join("workflows");
    let mut files = Vec::new();
    for entry in fs::read_dir(&dir).expect("read .github/workflows") {
        let path = entry.expect("workflow dir entry").path();
        if path.is_file()
            && matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("yml" | "yaml")
            )
        {
            files.push(path);
        }
    }
    files.sort();
    files
}

/// Ensures the YAML `run:` scanner itself is non-vacuous and catches every form
/// of `${{` injection inside `run:` (including quoted keys and `#` inside quotes
/// or block scalars), ignores YAML comments outside inline scalars, and fails
/// closed on unsupported/ambiguous YAML syntax.
#[test]
fn run_block_scanner_catches_expression_injection_variants() {
    let safe = r#"
# ${{ comment outside run is fine }}
description: |
  run: echo ${{ inside non-run block scalar is fine }}
steps:
  - if: ${{ github.event_name == 'push' }}
    env:
      FOO: ${{ inputs.foo }}
    working-directory: ${{ github.action_path }}
    run: | # ${{ header comment is outside scalar }}
      echo "$FOO"

      echo "still safe"
  - run: echo ok # ${{ github.ref }}
  - run: "echo ok" # ${{ github.ref }}
  - run: 'echo ok' # ${{ github.ref }}
"#;
    assert_eq!(assert_no_expressions_in_run_blocks("safe", safe), 4);

    let unsafe_cases = [
        ("inline", "steps:\n  - run: echo ${{ github.event.title }}"),
        (
            "double-quoted-key",
            "steps:\n  - \"run\": echo ${{ github.event.pull_request.title }}",
        ),
        (
            "single-quoted-key",
            "steps:\n  - 'run': echo ${{ github.event.pull_request.title }}",
        ),
        ("quoted", "steps:\n  - run: \"echo ${{ inputs.x }}\""),
        (
            "hash-inside-double-quotes",
            "steps:\n  - run: \"echo ok # ${{ github.ref }}\"",
        ),
        (
            "hash-inside-single-quotes",
            "steps:\n  - run: 'echo ok # ${{ github.ref }}'",
        ),
        (
            "escaped-single-quote-then-hash",
            "steps:\n  - run: 'echo ''hi'' # ${{ github.ref }}'",
        ),
        (
            "multiline-double-quoted",
            "steps:\n  - run: \"echo ok\n      # ${{ github.ref }}\"",
        ),
        (
            "unspaced-hash-in-plain-scalar",
            "steps:\n  - run: echo ok#${{ github.ref }}",
        ),
        (
            "comment-in-run",
            "steps:\n  - name: x\n    run: |\n      # ${{ secrets.TOKEN }}\n      echo ok\n",
        ),
        (
            "after-blank-line",
            "steps:\n  - run: |-\n      echo ok\n\n      echo ${{ github.ref }}\n",
        ),
        (
            "folded",
            "steps:\n  - run: >-\n      echo\n      ${{ matrix.target }}\n",
        ),
        (
            "multiline-plain",
            "steps:\n  - run: echo hello\n      ${{ github.actor }}\n",
        ),
    ];

    for (name, sample) in unsafe_cases {
        let blocks = extract_run_blocks(sample)
            .unwrap_or_else(|e| panic!("unexpected parse error for `{name}`: {e}"));
        assert!(
            blocks.iter().any(|b| b.body.contains("${{")),
            "scanner failed to detect `${{{{` in case `{name}` (blocks={blocks:?})"
        );
    }

    let fail_closed_cases = [
        (
            "escaped-double-quoted-key",
            "steps:\n  - \"r\\u0075n\": echo ${{ github.ref }}",
        ),
        (
            "flow-mapping",
            "steps:\n  - { run: \"echo ${{ github.ref }}\" }",
        ),
        ("explicit-key", "steps:\n  - ? run\n    : echo ok"),
        ("merge-key", "steps:\n  - <<: *base"),
        ("anchor-on-run", "steps:\n  - run: &a echo ok"),
        ("alias-on-run", "steps:\n  - run: *a"),
        ("tag-on-run", "steps:\n  - run: !str echo ok"),
        ("tab-indent", "steps:\n\t- run: echo ok"),
        ("unterminated-double-quote", "steps:\n  - run: \"echo ok"),
        ("unterminated-single-quote", "steps:\n  - run: 'echo ok"),
    ];

    for (name, sample) in fail_closed_cases {
        assert!(
            extract_run_blocks(sample).is_err(),
            "scanner must fail closed on unsupported YAML syntax `{name}`"
        );
    }
}

#[test]
fn zero_expressions_inside_any_run_block_across_action_workflows_and_init() {
    let action_yaml = fs::read_to_string(repo_root().join("action.yml")).expect("read action.yml");
    let action_runs = assert_no_expressions_in_run_blocks("action.yml", &action_yaml);
    assert_eq!(
        action_runs, 3,
        "expected exactly 3 `run:` blocks in action.yml"
    );

    let workflows = workflow_files();
    assert!(
        workflows.iter().any(|p| p.ends_with("ci.yml")),
        "missing .github/workflows/ci.yml"
    );
    assert!(
        workflows.iter().any(|p| p.ends_with("release.yml")),
        "missing .github/workflows/release.yml"
    );
    for path in workflows {
        let content = fs::read_to_string(&path).expect("read workflow");
        let label = path.file_name().unwrap().to_string_lossy();
        let count = assert_no_expressions_in_run_blocks(&label, &content);
        if label == "secondchair.yml" {
            assert_eq!(
                count, 0,
                "secondchair.yml should delegate entirely to the composite action with zero `run:` blocks"
            );
        } else {
            assert!(count >= 1, "expected at least one `run:` block in {label}");
        }
    }

    // Check `secondchair init` workflow output for starter and custom configs.
    let starter = RepoConfig::from_toml_str(render_starter_repo_config()).unwrap();
    let starter_wf = render_workflow(&starter);
    assert_eq!(
        assert_no_expressions_in_run_blocks("init(starter)", &starter_wf),
        0,
        "init starter workflow should contain zero `run:` blocks"
    );

    let custom_toml = r#"
schema_version = 1
[state]
variable_name = "CUSTOM_STATE"
[[providers]]
name = "cr"
kind = "coderabbit"
bot_login = "custom-bot's[bot]"
app_slug = "custom-app"
[[providers]]
name = "gr"
kind = "greptile"
api_key_env = "ALT_GREPTILE_KEY"
"#;
    let custom = RepoConfig::from_toml_str(custom_toml).unwrap();
    let custom_wf = render_workflow(&custom);
    assert_eq!(
        assert_no_expressions_in_run_blocks("init(custom)", &custom_wf),
        0,
        "init custom workflow should contain zero `run:` blocks"
    );
}

#[test]
fn action_yml_structure_and_init_input_contract() {
    let action_yaml = fs::read_to_string(repo_root().join("action.yml")).expect("read action.yml");
    assert!(action_yaml.contains("using: composite"));

    let declared_inputs = parse_action_input_names(&action_yaml);
    let expected_inputs: BTreeSet<String> = [
        "github-read-token",
        "github-write-token",
        "event-name",
        "event-action",
        "pr-number",
        "commit-sha",
        "dispatch-mode",
        "reset-provider",
        "reset-clear-pending",
        "allow-unattested-checksum",
        "build-from-source",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(declared_inputs, expected_inputs);

    // Verify the exact `with:` mapping emitted by `init` for `eshaffer321/secondchair@v<version>`
    // (both keys and exact token/event expressions) and confirm every key is declared.
    let starter = RepoConfig::from_toml_str(render_starter_repo_config()).unwrap();
    let starter_wf = render_workflow(&starter);
    assert!(starter_wf.contains(&format!(
        "uses: eshaffer321/secondchair@v{}",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(!starter_wf.contains("<owner>"));
    let mut in_action_with = false;
    let mut with_indent = 0usize;
    let mut seen_with = BTreeMap::new();
    for raw in starter_wf.lines() {
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.contains("secondchair@") {
            in_action_with = true;
            continue;
        }
        if !in_action_with {
            continue;
        }
        let indent = leading_spaces(line).unwrap();
        if with_indent == 0 {
            if trimmed == "with:" {
                with_indent = indent;
            }
            continue;
        }
        if trimmed.is_empty() || indent <= with_indent {
            break;
        }
        if let Some((key, rhs)) = split_mapping_key(trimmed).unwrap() {
            seen_with.insert(key, strip_plain_yaml_comment_aware(rhs).to_owned());
        }
    }
    let expected_init_with: BTreeMap<String, String> = BTreeMap::from([
        ("github-read-token".into(), "${{ github.token }}".into()),
        (
            "github-write-token".into(),
            "${{ secrets.SECONDCHAIR_GITHUB_TOKEN }}".into(),
        ),
        ("event-name".into(), "${{ github.event_name }}".into()),
        ("event-action".into(), "${{ github.event.action }}".into()),
        (
            "pr-number".into(),
            "${{ github.event.pull_request.number || github.event.issue.number || github.event.check_run.pull_requests[0].number || inputs.pr }}".into(),
        ),
        (
            "commit-sha".into(),
            "${{ github.event.check_run.head_sha || github.event.sha }}".into(),
        ),
        ("dispatch-mode".into(), "${{ inputs.mode }}".into()),
        ("reset-provider".into(), "${{ inputs.provider }}".into()),
        (
            "reset-clear-pending".into(),
            "${{ inputs.clear_pending }}".into(),
        ),
    ]);
    assert_eq!(seen_with, expected_init_with);
    for key in seen_with.keys() {
        assert!(
            declared_inputs.contains(key),
            "init workflow passes undeclared action input `{key}`"
        );
    }

    // Verify both `init` and the dogfood workflow carry template v2 header, off-minute cron,
    // `issue_comment` `edited` with bot-self-edit and active-pending-dispatch guards, and
    // pass managed-anchor validation + fork-safety lint cleanly.
    let dogfood_wf =
        fs::read_to_string(repo_root().join(".github/workflows/secondchair.yml")).unwrap();
    let dogfood_cfg = RepoConfig::load(repo_root().join(".secondchair.toml")).unwrap();
    for (label, wf, cfg) in [
        ("init(starter)", &starter_wf, &starter),
        ("secondchair.yml", &dogfood_wf, &dogfood_cfg),
    ] {
        assert!(
            wf.starts_with(&format!("{WORKFLOW_TEMPLATE_HEADER}\nname: secondchair\n")),
            "{label}: missing `{WORKFLOW_TEMPLATE_HEADER}` header"
        );
        assert!(
            wf.contains(&format!("- cron: \"{DEFAULT_WORKFLOW_CRON}\"\n")),
            "{label}: missing off-minute cron `{DEFAULT_WORKFLOW_CRON}`"
        );
        assert!(
            !wf.contains("*/15 * * * *"),
            "{label}: must not retain legacy `*/15 * * * *` cron"
        );
        assert!(
            wf.contains("  issue_comment:\n    types: [created, edited]\n"),
            "{label}: missing `issue_comment: types: [created, edited]`"
        );
        assert!(
            wf.contains("github.event.action == 'edited'")
                && wf.contains("github.event.sender.type == 'Bot'")
                && wf.contains("github.event.sender.login == github.event.comment.user.login"),
            "{label}: missing bot-self-edit sender guard on `issue_comment` `edited`"
        );
        assert_eq!(
            wf.matches("!contains(vars.SECONDCHAIR_STATE, '\"pending_dispatches\":{}')")
                .count(),
            2,
            "{label}: expected pending_dispatches skip-gate on both `issue_comment` `edited` and `schedule`"
        );
        let scanned = scan_workflow(wf)
            .unwrap_or_else(|e| panic!("{label}: scan_workflow failed: {}", e.reason()));
        assert_eq!(scanned.template_version, Some(WORKFLOW_TEMPLATE_VERSION));
        validate_managed_workflow(&scanned, cfg)
            .unwrap_or_else(|e| panic!("{label}: validate_managed_workflow failed: {e}"));
        assert!(
            lint_workflow_and_config(&scanned, cfg).is_empty(),
            "{label}: unexpected fork-safety lint findings"
        );
    }

    let steps = parse_action_steps(&action_yaml);
    assert_eq!(steps.len(), 3);
    for step in &steps {
        if step.run.is_some() {
            assert_eq!(
                step.shell.as_deref(),
                Some("bash"),
                "step `{:?}` must specify `shell: bash`",
                step.id
            );
        }
    }

    let build_step = find_step(&steps, "build-binary");
    assert_eq!(
        build_step.working_directory.as_deref(),
        Some("${{ github.action_path }}"),
        "source fallback must set working-directory to github.action_path"
    );
    assert_eq!(
        build_step.if_expr.as_deref(),
        Some("inputs.build-from-source == 'true'")
    );
    assert!(build_step.run.as_ref().unwrap().body.contains(
        "cargo build --release --locked --target-dir \"$RUNNER_TEMP/secondchair-target\""
    ));

    let resolve_step = find_step(&steps, "resolve-binary");
    assert_eq!(
        resolve_step.if_expr.as_deref(),
        Some("inputs.build-from-source != 'true'")
    );
    let expected_resolve_env: BTreeMap<String, String> = BTreeMap::from([
        (
            "BUILD_FROM_SOURCE".into(),
            "${{ inputs.build-from-source }}".into(),
        ),
        (
            "ALLOW_UNATTESTED_CHECKSUM".into(),
            "${{ inputs.allow-unattested-checksum }}".into(),
        ),
        (
            "ACTION_REPOSITORY".into(),
            "${{ github.action_repository }}".into(),
        ),
        ("ACTION_REF".into(), "${{ github.action_ref }}".into()),
        ("ACTION_PATH".into(), "${{ github.action_path }}".into()),
        ("SERVER_URL".into(), "${{ github.server_url }}".into()),
        ("GH_TOKEN".into(), "${{ inputs.github-read-token }}".into()),
        ("RUNNER_OS".into(), "${{ runner.os }}".into()),
        ("RUNNER_ARCH".into(), "${{ runner.arch }}".into()),
    ]);
    assert_eq!(resolve_step.env, expected_resolve_env);

    let run_step = find_step(&steps, "run-secondchair");
    let expected_run_env: BTreeMap<String, String> = BTreeMap::from([
        (
            "SECONDCHAIR_BIN".into(),
            "${{ steps.resolve-binary.outputs.binary || steps.build-binary.outputs.binary }}"
                .into(),
        ),
        (
            "GITHUB_TOKEN".into(),
            "${{ inputs.github-read-token }}".into(),
        ),
        (
            "SECONDCHAIR_GITHUB_TOKEN".into(),
            "${{ inputs.github-write-token }}".into(),
        ),
        ("SC_REPO".into(), "${{ github.repository }}".into()),
        ("SC_EVENT_NAME".into(), "${{ inputs.event-name }}".into()),
        (
            "SC_EVENT_ACTION".into(),
            "${{ inputs.event-action }}".into(),
        ),
        ("SC_PR_NUMBER".into(), "${{ inputs.pr-number }}".into()),
        ("SC_COMMIT_SHA".into(), "${{ inputs.commit-sha }}".into()),
        (
            "SC_DISPATCH_MODE".into(),
            "${{ inputs.dispatch-mode }}".into(),
        ),
        (
            "SC_RESET_PROVIDER".into(),
            "${{ inputs.reset-provider }}".into(),
        ),
        (
            "SC_RESET_CLEAR_PENDING".into(),
            "${{ inputs.reset-clear-pending }}".into(),
        ),
    ]);
    assert_eq!(run_step.env, expected_run_env);
}

#[test]
fn ci_release_and_deny_contracts() {
    let ci = fs::read_to_string(repo_root().join(".github/workflows/ci.yml")).unwrap();
    assert!(ci.contains("permissions: {}"));
    // `pull_request:` must run on PRs targeting any branch (no nested `branches:` filter).
    let ci_lines: Vec<&str> = ci.lines().map(|l| l.trim_end_matches('\r')).collect();
    let pr_idx = ci_lines
        .iter()
        .position(|l| l.trim() == "pull_request:")
        .expect("ci.yml must trigger on pull_request");
    let pr_indent = leading_spaces(ci_lines[pr_idx]).unwrap();
    let next_non_empty = ci_lines[pr_idx + 1..]
        .iter()
        .find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .expect("expected line after pull_request:");
    assert!(
        leading_spaces(next_non_empty).unwrap() <= pr_indent,
        "ci.yml `pull_request:` must not filter target branches; found `{next_non_empty}`"
    );
    assert!(ci.contains("cargo fmt --check"));
    assert!(ci.contains("cargo clippy --locked --lib --bins -- -D warnings"));
    assert!(ci.contains("cargo clippy --locked --all-targets -- -D warnings"));
    assert!(ci.contains("cargo test --locked"));
    assert!(ci.contains("toolchain: \"1.89\""));
    assert!(ci.contains("cargo check --locked"));
    assert!(ci.contains("cargo deny --locked check"));
    assert!(ci.contains("persist-credentials: false"));
    assert!(!ci.contains("cargo publish"));

    let release = fs::read_to_string(repo_root().join(".github/workflows/release.yml")).unwrap();
    assert!(release.contains("permissions: {}"));
    assert!(release.contains("- \"v*\""));
    let expected_targets = [
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
    ];
    for target in expected_targets {
        assert!(
            release.contains(target),
            "release.yml missing target `{target}`"
        );
    }
    assert!(release.contains("os: macos-15\n"));
    assert!(release.contains("os: macos-15-intel\n"));
    let release_build_steps = parse_action_steps(&release);
    for (name, expected_if, expected_cmd) in [
        (
            "Install musl toolchain",
            "endsWith(matrix.target, '-linux-musl')",
            "sudo apt-get install",
        ),
        (
            "Build static musl binary",
            "endsWith(matrix.target, '-linux-musl')",
            "cargo build --release --locked --target \"$TARGET\"",
        ),
        (
            "Build native macOS binary",
            "endsWith(matrix.target, '-apple-darwin')",
            "cargo build --release --locked --target \"$TARGET\"",
        ),
        (
            "Verify binary is statically linked",
            "endsWith(matrix.target, '-linux-musl')",
            "not a dynamic executable",
        ),
        (
            "Verify macOS binary linkage and smoke-run",
            "endsWith(matrix.target, '-apple-darwin')",
            "otool -L",
        ),
        (
            "Package release tarball (Linux)",
            "endsWith(matrix.target, '-linux-musl')",
            "--sort=name",
        ),
        (
            "Package release tarball (macOS)",
            "endsWith(matrix.target, '-apple-darwin')",
            "COPYFILE_DISABLE=1",
        ),
    ] {
        let step = find_step_by_name(&release_build_steps, name);
        assert_eq!(
            step.if_expr.as_deref(),
            Some(expected_if),
            "release.yml step `{name}` has wrong or missing `if:` guard"
        );
        let body = &step
            .run
            .as_ref()
            .unwrap_or_else(|| panic!("release.yml step `{name}` missing `run:`"))
            .body;
        assert!(
            body.contains(expected_cmd),
            "release.yml step `{name}` missing `{expected_cmd}`"
        );
    }
    let mac_verify = find_step_by_name(
        &release_build_steps,
        "Verify macOS binary linkage and smoke-run",
    );
    let mac_verify_body = &mac_verify.run.as_ref().unwrap().body;
    assert!(mac_verify_body.contains("\"$bin\" --version"));
    assert!(mac_verify_body.contains("(^|/)\\.\\.(/|$)"));
    assert!(release.contains("SHA256SUMS"));
    assert!(release.contains("actions/attest-build-provenance@"));
    assert!(release.contains("id-token: write"));
    assert!(release.contains("attestations: write"));
    assert!(release.contains("contents: write"));
    let sums_pos = release
        .find("sha256sum \\")
        .expect("missing sha256sum command");
    let sums_end = release[sums_pos..]
        .find("> SHA256SUMS")
        .expect("missing > SHA256SUMS redirect");
    let sums_args = shell_command_args(&release[sums_pos..sums_pos + sums_end]);
    let draft_pos = release
        .find("gh release create \"$RELEASE_TAG\"")
        .expect("missing draft gh release create");
    let draft_flag_pos = release[draft_pos..]
        .find("--draft")
        .expect("missing --draft flag on gh release create");
    let attest_pos = release
        .find("actions/attest-build-provenance@")
        .expect("missing attestation step");
    let publish_pos = release
        .find("--draft=false")
        .expect("missing gh release edit --draft=false");
    let draft_end = release[draft_pos..publish_pos]
        .find("dist/SHA256SUMS")
        .map(|off| off + "dist/SHA256SUMS".len())
        .expect("missing dist/SHA256SUMS argument in gh release create");
    let draft_args = shell_command_args(&release[draft_pos..draft_pos + draft_end]);
    for target in expected_targets {
        let archive = format!("\"secondchair-${{RELEASE_TAG}}-{target}.tar.gz\"");
        let dist_archive = format!("\"dist/secondchair-${{RELEASE_TAG}}-{target}.tar.gz\"");
        assert!(
            sums_args.iter().any(|arg| arg == &archive),
            "SHA256SUMS command arguments missing {archive}: {sums_args:?}"
        );
        assert!(
            draft_args.iter().any(|arg| arg == &dist_archive),
            "gh release create command arguments missing {dist_archive}: {draft_args:?}"
        );
    }
    assert!(
        attest_pos < publish_pos && draft_pos + draft_flag_pos < publish_pos,
        "release must attest and create draft before publishing immutable release"
    );
    assert!(!release.contains("cargo publish"));
    let tap_pos = release
        .find("\n  update-homebrew-tap:")
        .expect("missing update-homebrew-tap job");
    let tap_section = &release[tap_pos..];
    assert!(tap_section.contains("needs: publish"));
    assert!(tap_section.contains("permissions: {}"));
    assert!(tap_section.contains("if: steps.check-token.outputs.enabled == 'true'"));
    assert!(tap_section.contains("repository: eshaffer321/homebrew-tap"));
    assert!(tap_section.contains("persist-credentials: false"));
    assert!(tap_section.contains("git -C tap diff --cached --quiet"));
    assert!(tap_section.contains("[[ -L \"$formula_dir\" || -L \"$formula_path\" ]]"));
    assert!(tap_section.contains("credential.helper='!gh auth git-credential'"));
    let tap_steps = parse_action_steps(tap_section);
    let check_token_step =
        find_step_by_name(&tap_steps, "Check HOMEBREW_TAP_GITHUB_TOKEN availability");
    assert_eq!(
        check_token_step.env.get("HOMEBREW_TAP_GITHUB_TOKEN"),
        Some(&"${{ secrets.HOMEBREW_TAP_GITHUB_TOKEN }}".to_owned())
    );
    let update_step = find_step_by_name(&tap_steps, "Update Formula/secondchair.rb and push");
    assert_eq!(
        update_step.if_expr.as_deref(),
        Some("steps.check-token.outputs.enabled == 'true'")
    );
    let update_body = &update_step.run.as_ref().unwrap().body;
    assert!(
        !update_body.contains("  version "),
        "generated Homebrew formula must omit redundant `version` line"
    );
    assert!(
        update_body.contains("semver_gt \"$current_tag\" \"$RELEASE_TAG\""),
        "update-homebrew-tap must skip downgrades when existing formula is newer"
    );

    let deny_raw = fs::read_to_string(repo_root().join("deny.toml")).unwrap();
    let deny: toml::Value = toml::from_str(&deny_raw).expect("deny.toml must be valid TOML");
    assert_eq!(deny["advisories"]["yanked"].as_str(), Some("deny"));
    assert_eq!(deny["bans"]["wildcards"].as_str(), Some("deny"));
    assert_eq!(deny["bans"]["allow-wildcard-paths"].as_bool(), Some(true));
    assert_eq!(deny["sources"]["unknown-registry"].as_str(), Some("deny"));
    assert_eq!(deny["sources"]["unknown-git"].as_str(), Some("deny"));
    assert_eq!(deny["licenses"]["private"]["ignore"].as_bool(), Some(true));
    let allowed: BTreeSet<&str> = deny["licenses"]["allow"]
        .as_array()
        .expect("licenses.allow array")
        .iter()
        .filter_map(toml::Value::as_str)
        .collect();
    for required in [
        "Apache-2.0",
        "BSD-3-Clause",
        "CDLA-Permissive-2.0",
        "ISC",
        "MIT",
        "Unicode-3.0",
    ] {
        assert!(
            allowed.contains(required),
            "deny.toml missing required SPDX license `{required}`"
        );
    }
}

#[cfg(unix)]
mod unix_exec {
    use std::collections::BTreeMap;
    use std::io::Write as _;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::process::{Command, Output, Stdio};

    use secondchair::cli::Cli;
    use tempfile::{TempDir, tempdir};

    use super::*;

    const PINNED_SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    const PINNED_SHA_64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const READ_TOKEN: &str = "ghs_action_test_read_sentinel_998877";
    const WRITE_TOKEN: &str = "github_pat_action_test_write_sentinel_665544";

    struct TarEntry<'a> {
        name: &'a str,
        mode: u32,
        typeflag: u8,
        linkname: &'a str,
        data: &'a [u8],
    }

    fn write_octal(field: &mut [u8], value: u64) {
        let width = field.len() - 1;
        let formatted = format!("{value:0width$o}");
        assert!(
            formatted.len() <= width,
            "octal value {value} overflows field width {width}"
        );
        field[..width].copy_from_slice(formatted.as_bytes());
        field[width] = 0;
    }

    /// Builds a deterministic POSIX `ustar` `.tar.gz` byte stream using the system
    /// `gzip` command (no Python, no extra crate dependencies, and allows crafting
    /// exact traversal/symlink/hardlink/setuid test archives).
    fn build_tar_gz(entries: &[TarEntry<'_>]) -> Vec<u8> {
        let mut tar = Vec::new();
        for entry in entries {
            let mut header = [0u8; 512];
            let name_bytes = entry.name.as_bytes();
            assert!(name_bytes.len() <= 100);
            header[..name_bytes.len()].copy_from_slice(name_bytes);
            write_octal(&mut header[100..108], u64::from(entry.mode));
            write_octal(&mut header[108..116], 0);
            write_octal(&mut header[116..124], 0);
            write_octal(&mut header[124..136], entry.data.len() as u64);
            write_octal(&mut header[136..148], 1_700_000_000);
            header[148..156].fill(b' ');
            header[156] = entry.typeflag;
            let link_bytes = entry.linkname.as_bytes();
            assert!(link_bytes.len() <= 100);
            header[157..157 + link_bytes.len()].copy_from_slice(link_bytes);
            header[257..263].copy_from_slice(b"ustar\0");
            header[263..265].copy_from_slice(b"00");
            header[265..269].copy_from_slice(b"root");
            header[297..301].copy_from_slice(b"root");
            write_octal(&mut header[329..337], 0);
            write_octal(&mut header[337..345], 0);

            let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
            let chk = format!("{checksum:06o}\0 ");
            header[148..156].copy_from_slice(chk.as_bytes());

            tar.extend_from_slice(&header);
            tar.extend_from_slice(entry.data);
            let rem = entry.data.len() % 512;
            if rem != 0 {
                tar.resize(tar.len() + (512 - rem), 0);
            }
        }
        tar.resize(tar.len() + 1024, 0);

        let mut child = Command::new("gzip")
            .args(["-n", "-c"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn gzip");
        child.stdin.take().unwrap().write_all(&tar).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "gzip failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    fn valid_tar_gz() -> Vec<u8> {
        let payload = b"#!/bin/sh\necho secondchair-stub-ok\n";
        build_tar_gz(&[TarEntry {
            name: "secondchair",
            mode: 0o755,
            typeflag: b'0',
            linkname: "",
            data: payload,
        }])
    }

    fn sha256_of_file(path: &Path) -> String {
        for (cmd, args) in [
            ("sha256sum", vec![path.to_str().unwrap()]),
            ("shasum", vec!["-a", "256", path.to_str().unwrap()]),
        ] {
            if let Ok(out) = Command::new(cmd).args(&args).output()
                && out.status.success()
            {
                let text = String::from_utf8(out.stdout).unwrap();
                return text.split_whitespace().next().unwrap().to_owned();
            }
        }
        panic!("neither sha256sum nor shasum is available on host");
    }

    fn write_exec(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        crate::common::write_executable(&path, &format!("#!/bin/sh\n{body}\n"));
        path
    }

    fn locate_host_tool(name: &str) -> Option<PathBuf> {
        let path_var = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if candidate.is_file()
                && fs::metadata(&candidate)
                    .map(|m| m.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false)
            {
                return Some(candidate);
            }
        }
        None
    }

    /// Creates a minimal isolated `PATH` directory containing symlinks to only the
    /// required POSIX tools (explicitly omitting `gh` unless the caller adds a stub).
    fn build_restricted_bin_dir(dir: &Path) {
        fs::create_dir_all(dir).unwrap();
        for tool in [
            "awk", "bash", "cat", "chmod", "cmp", "cp", "find", "grep", "gzip", "mkdir", "mktemp",
            "mv", "rm", "sed", "sh", "tar", "touch", "tr", "wc",
        ] {
            let src = locate_host_tool(tool)
                .unwrap_or_else(|| panic!("required host tool `{tool}` not found on PATH"));
            symlink(src, dir.join(tool)).unwrap();
        }
        if let Some(src) = locate_host_tool("sha256sum") {
            symlink(src, dir.join("sha256sum")).unwrap();
        }
        if let Some(src) = locate_host_tool("shasum") {
            symlink(src, dir.join("shasum")).unwrap();
        }
    }

    fn action_step_script(id: &str) -> String {
        let yaml = fs::read_to_string(repo_root().join("action.yml")).unwrap();
        let steps = parse_action_steps(&yaml);
        find_step(&steps, id).run.as_ref().unwrap().body.clone()
    }

    fn run_bash_script(script: &str, cwd: &Path, envs: &BTreeMap<String, String>) -> Output {
        Command::new("/bin/bash")
            .args(["--noprofile", "--norc", "-c", script])
            .current_dir(cwd)
            .env_clear()
            .envs(envs)
            .output()
            .expect("spawn /bin/bash")
    }

    struct ResolveHarness {
        root: TempDir,
        bin_dir: PathBuf,
        action_path: PathBuf,
        runner_temp: PathBuf,
        fixtures_dir: PathBuf,
        github_output: PathBuf,
        curl_log: PathBuf,
        gh_log: PathBuf,
        tar_log: PathBuf,
    }

    impl ResolveHarness {
        fn new() -> Self {
            let root = tempdir().unwrap();
            let bin_dir = root.path().join("bin");
            let action_path = root.path().join("action");
            let runner_temp = root.path().join("runner-temp");
            let fixtures_dir = root.path().join("fixtures");
            let github_output = root.path().join("github-output");
            let curl_log = root.path().join("curl.log");
            let gh_log = root.path().join("gh.log");
            let tar_log = root.path().join("tar.log");

            build_restricted_bin_dir(&bin_dir);
            // Replace the direct `tar` symlink with a recording wrapper that separates
            // listing invocations (`LIST:`) from extraction invocations (`EXTRACT:`).
            let real_tar = locate_host_tool("tar").expect("host `tar` not found on PATH");
            fs::remove_file(bin_dir.join("tar")).unwrap();
            let tar_wrapper = format!(
                r#"set -eu
mode="OTHER"
pos=0
skip_next=0
for arg in "$@"; do
  pos=$((pos + 1))
  if [ "$skip_next" -eq 1 ]; then
    skip_next=0
    continue
  fi
  case "$arg" in
    --extract|--get)
      mode="EXTRACT"
      ;;
    --list)
      if [ "$mode" = "OTHER" ]; then mode="LIST"; fi
      ;;
    -f|-C|--file|--directory)
      skip_next=1
      ;;
    --file=*|--directory=*|--*)
      ;;
    -*)
      case "$arg" in
        *x*) mode="EXTRACT" ;;
        *t*) if [ "$mode" = "OTHER" ]; then mode="LIST"; fi ;;
      esac
      case "$arg" in
        *f|*C) skip_next=1 ;;
      esac
      ;;
    *)
      if [ "$pos" -eq 1 ]; then
        case "$arg" in
          *x*) mode="EXTRACT" ;;
          *t*) if [ "$mode" = "OTHER" ]; then mode="LIST"; fi ;;
        esac
        case "$arg" in
          *f|*C) skip_next=1 ;;
        esac
      fi
      ;;
  esac
done
printf '%s:' "$mode" >> "{tar_log}"
for arg in "$@"; do
  printf ' %s' "$arg" >> "{tar_log}"
done
printf '\n' >> "{tar_log}"
exec "{real_tar}" "$@"
"#,
                tar_log = tar_log.display(),
                real_tar = real_tar.display(),
            );
            write_exec(&bin_dir, "tar", &tar_wrapper);

            fs::create_dir_all(&action_path).unwrap();
            fs::create_dir_all(&runner_temp).unwrap();
            fs::create_dir_all(&fixtures_dir).unwrap();
            fs::write(&github_output, "").unwrap();
            fs::write(
                action_path.join("Cargo.toml"),
                "[package]\nname = \"secondchair\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = { version = \"1\" }\n",
            )
            .unwrap();

            // Fake `curl` enforces strict HTTPS flags, logs argv, and serves the matching fixture by basename.
            let curl_body = format!(
                r#"set -eu
printf 'CALL:' >> "{curl_log}"
out=""
url=""
saw_proto=0
saw_proto_redir=0
saw_tls=0
prev=""
for arg in "$@"; do
  printf ' %s' "$arg" >> "{curl_log}"
  if [ "$prev" = "--output" ]; then
    out="$arg"
  elif [ "$prev" = "--proto" ] && [ "$arg" = "=https" ]; then
    saw_proto=1
  elif [ "$prev" = "--proto-redir" ] && [ "$arg" = "=https" ]; then
    saw_proto_redir=1
  elif [ "$arg" = "--tlsv1.2" ]; then
    saw_tls=1
  fi
  url="$arg"
  prev="$arg"
done
printf '\n' >> "{curl_log}"
if [ "$saw_proto" -ne 1 ] || [ "$saw_proto_redir" -ne 1 ] || [ "$saw_tls" -ne 1 ]; then
  echo "fake-curl: missing strict HTTPS flags" >&2
  exit 22
fi
base="${{url##*/}}"
src="{fixtures}/$base"
if [ ! -f "$src" ]; then
  echo "fake-curl: 404 $base" >&2
  exit 22
fi
cp "$src" "$out"
"#,
                curl_log = curl_log.display(),
                fixtures = fixtures_dir.display(),
            );
            write_exec(&bin_dir, "curl", &curl_body);

            Self {
                root,
                bin_dir,
                action_path,
                runner_temp,
                fixtures_dir,
                github_output,
                curl_log,
                gh_log,
                tar_log,
            }
        }

        fn tar_log_contents(&self) -> String {
            fs::read_to_string(&self.tar_log).unwrap_or_default()
        }

        fn tar_extract_count(&self) -> usize {
            self.tar_log_contents()
                .lines()
                .filter(|line| line.starts_with("EXTRACT:"))
                .count()
        }

        fn tar_list_count(&self) -> usize {
            self.tar_log_contents()
                .lines()
                .filter(|line| line.starts_with("LIST:"))
                .count()
        }

        fn assert_zero_tar_extractions(&self, context: &str) {
            assert_eq!(
                self.tar_extract_count(),
                0,
                "expected zero tar extractions for `{context}`, got tar log:\n{}",
                self.tar_log_contents()
            );
        }

        fn install_gh_stub(&self, verify_exit: i32, resolved_sha: &str) {
            let body = format!(
                r#"set -eu
printf 'CALL:' >> "{gh_log}"
for arg in "$@"; do
  printf ' %s' "$arg" >> "{gh_log}"
done
printf '\n' >> "{gh_log}"
if [ "$1" = "api" ]; then
  printf '%s\n' "{resolved_sha}"
  exit 0
fi
if [ "$1" = "attestation" ] && [ "$2" = "verify" ]; then
  exit {verify_exit}
fi
echo "fake-gh: unexpected subcommand" >&2
exit 9
"#,
                gh_log = self.gh_log.display(),
                resolved_sha = resolved_sha,
                verify_exit = verify_exit,
            );
            write_exec(&self.bin_dir, "gh", &body);
        }

        fn base_env(&self) -> BTreeMap<String, String> {
            BTreeMap::from([
                ("PATH".into(), self.bin_dir.to_string_lossy().into_owned()),
                (
                    "RUNNER_TEMP".into(),
                    self.runner_temp.to_string_lossy().into_owned(),
                ),
                (
                    "GITHUB_OUTPUT".into(),
                    self.github_output.to_string_lossy().into_owned(),
                ),
                (
                    "ACTION_PATH".into(),
                    self.action_path.to_string_lossy().into_owned(),
                ),
                ("ACTION_REPOSITORY".into(), "acme/secondchair".into()),
                ("ACTION_REF".into(), PINNED_SHA.into()),
                ("SERVER_URL".into(), "https://github.com".into()),
                ("GH_TOKEN".into(), READ_TOKEN.into()),
                ("RUNNER_OS".into(), "Linux".into()),
                ("RUNNER_ARCH".into(), "X64".into()),
                ("BUILD_FROM_SOURCE".into(), "false".into()),
                ("ALLOW_UNATTESTED_CHECKSUM".into(), "false".into()),
            ])
        }

        fn run(&self, env: &BTreeMap<String, String>) -> Output {
            let script = action_step_script("resolve-binary");
            run_bash_script(&script, self.root.path(), env)
        }

        fn installed_bin(&self) -> PathBuf {
            self.runner_temp.join("secondchair-bin").join("secondchair")
        }
    }

    #[test]
    fn resolve_binary_verifies_gh_attestation_for_sha_and_tag_refs() {
        let h = ResolveHarness::new();
        h.install_gh_stub(0, PINNED_SHA);
        let archive_x64 = "secondchair-v0.1.0-x86_64-unknown-linux-musl.tar.gz";
        let archive_arm = "secondchair-v0.1.0-aarch64-unknown-linux-musl.tar.gz";
        fs::write(h.fixtures_dir.join(archive_x64), valid_tar_gz()).unwrap();
        fs::write(h.fixtures_dir.join(archive_arm), valid_tar_gz()).unwrap();

        // 1. Pinned 40-hex commit SHA on Linux X64: must NOT call `gh api`, must pin `--source-digest`.
        let out = h.run(&h.base_env());
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let gh_log = fs::read_to_string(&h.gh_log).unwrap();
        assert!(
            !gh_log.contains(" api "),
            "SHA-pinned ref must not call gh api: {gh_log}"
        );
        assert!(gh_log.contains("attestation verify "));
        assert!(gh_log.contains("--repo acme/secondchair"));
        assert!(
            gh_log.contains("--signer-workflow acme/secondchair/.github/workflows/release.yml")
        );
        assert!(gh_log.contains(&format!("--source-digest {PINNED_SHA}")));

        let output_line = fs::read_to_string(&h.github_output).unwrap();
        assert_eq!(
            output_line.trim(),
            format!("binary={}", h.installed_bin().display())
        );
        let mode = fs::metadata(h.installed_bin())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
        let bin_out = Command::new(h.installed_bin()).output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&bin_out.stdout).trim(),
            "secondchair-stub-ok"
        );
        assert_eq!(
            h.tar_list_count(),
            2,
            "expected `-tzf` and `-tvzf` listings before extraction"
        );
        assert_eq!(
            h.tar_extract_count(),
            1,
            "expected exactly one tar extraction for valid archive"
        );

        // 2. Tag ref on Linux ARM64: resolves digest via `gh api` and pins both `--source-digest` and `--source-ref`.
        fs::write(&h.gh_log, "").unwrap();
        fs::write(&h.github_output, "").unwrap();
        let mut env = h.base_env();
        env.insert("ACTION_REF".into(), "v0.1.0".into());
        env.insert("RUNNER_ARCH".into(), "ARM64".into());
        let out = h.run(&env);
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let gh_log = fs::read_to_string(&h.gh_log).unwrap();
        assert!(
            gh_log.contains(
                "api --hostname github.com repos/acme/secondchair/commits/v0.1.0 --jq .sha"
            )
        );
        assert!(gh_log.contains("--hostname github.com --repo acme/secondchair"));
        assert!(gh_log.contains(&format!("--source-digest {PINNED_SHA}")));
        assert!(gh_log.contains("--source-ref refs/tags/v0.1.0"));
        let curl_log = fs::read_to_string(&h.curl_log).unwrap();
        assert!(curl_log.contains(archive_arm));
    }

    #[test]
    fn resolve_binary_fails_closed_on_missing_gh_failed_attestation_and_checksum_mismatch() {
        let archive_name = "secondchair-v0.1.0-x86_64-unknown-linux-musl.tar.gz";

        // 1. Missing `gh` without opt-in fails closed BEFORE downloading or extracting.
        let h = ResolveHarness::new();
        let archive_path = h.fixtures_dir.join(archive_name);
        fs::write(&archive_path, valid_tar_gz()).unwrap();
        let out = h.run(&h.base_env());
        assert!(!out.status.success());
        assert!(!h.curl_log.exists(), "must fail before calling curl");
        h.assert_zero_tar_extractions("missing-gh-no-opt-in");
        assert!(!h.installed_bin().exists());

        // 2. Failed `gh attestation verify` fails closed even when `allow-unattested-checksum=true`
        //    and a matching pinned local `SHA256SUMS` exists.
        let h2 = ResolveHarness::new();
        let a2 = h2.fixtures_dir.join(archive_name);
        fs::write(&a2, valid_tar_gz()).unwrap();
        let digest = sha256_of_file(&a2);
        fs::write(
            h2.action_path.join("SHA256SUMS"),
            format!("{digest}  {archive_name}\n"),
        )
        .unwrap();
        h2.install_gh_stub(1, PINNED_SHA);
        let mut env = h2.base_env();
        env.insert("ALLOW_UNATTESTED_CHECKSUM".into(), "true".into());
        let out = h2.run(&env);
        assert!(!out.status.success());
        h2.assert_zero_tar_extractions("failed-gh-attestation");
        assert!(!h2.installed_bin().exists());

        // 3. Missing `gh` + `allow-unattested-checksum=true` + remote-only `SHA256SUMS`
        //    (no pinned local `$ACTION_PATH/SHA256SUMS`) MUST fail closed before downloading.
        let h_remote = ResolveHarness::new();
        fs::write(h_remote.fixtures_dir.join(archive_name), valid_tar_gz()).unwrap();
        fs::write(
            h_remote.fixtures_dir.join("SHA256SUMS"),
            format!("{digest}  {archive_name}\n"),
        )
        .unwrap();
        let mut env_remote = h_remote.base_env();
        env_remote.insert("ALLOW_UNATTESTED_CHECKSUM".into(), "true".into());
        let out = h_remote.run(&env_remote);
        assert!(
            !out.status.success(),
            "remote-only SHA256SUMS must be rejected per 04 §6"
        );
        assert!(
            !h_remote.curl_log.exists(),
            "must fail before downloading when action-local SHA256SUMS is missing"
        );
        h_remote.assert_zero_tar_extractions("remote-only-sha256sums");
        assert!(!h_remote.installed_bin().exists());

        // 4. Missing `gh` + `allow-unattested-checksum=true` + mismatched local checksum fails before extraction.
        let h3 = ResolveHarness::new();
        let a3 = h3.fixtures_dir.join(archive_name);
        fs::write(&a3, valid_tar_gz()).unwrap();
        let wrong_digest = "f".repeat(64);
        fs::write(
            h3.action_path.join("SHA256SUMS"),
            format!("{wrong_digest}  {archive_name}\n"),
        )
        .unwrap();
        let mut env = h3.base_env();
        env.insert("ALLOW_UNATTESTED_CHECKSUM".into(), "true".into());
        let out = h3.run(&env);
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("checksum mismatch"),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        h3.assert_zero_tar_extractions("checksum-mismatch");
        assert!(!h3.installed_bin().exists());

        // 5. Missing `gh` + `allow-unattested-checksum=true` + duplicate local SHA256SUMS entries fails.
        fs::write(
            h3.action_path.join("SHA256SUMS"),
            format!("{digest}  {archive_name}\n{digest}  {archive_name}\n"),
        )
        .unwrap();
        assert!(!h3.run(&env).status.success());
        h3.assert_zero_tar_extractions("duplicate-sha256sums");
        assert!(!h3.installed_bin().exists());

        // 6. Missing `gh` + `allow-unattested-checksum=true` + missing entry in local SHA256SUMS fails.
        fs::write(
            h3.action_path.join("SHA256SUMS"),
            format!("{digest}  other-file.tar.gz\n"),
        )
        .unwrap();
        assert!(!h3.run(&env).status.success());
        h3.assert_zero_tar_extractions("missing-entry-sha256sums");
        assert!(!h3.installed_bin().exists());

        // 7. Missing `gh` + `allow-unattested-checksum=true` + valid pinned local SHA256SUMS
        //    succeeds with a warning and never downloads `SHA256SUMS`.
        fs::write(&h3.curl_log, "").unwrap();
        fs::write(
            h3.action_path.join("SHA256SUMS"),
            format!("{digest}  {archive_name}\n"),
        )
        .unwrap();
        let out = h3.run(&env);
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("::warning::"));
        let curl_log = fs::read_to_string(&h3.curl_log).unwrap();
        assert!(
            !curl_log.contains("SHA256SUMS"),
            "must never download SHA256SUMS from the release endpoint: {curl_log}"
        );
        assert_eq!(h3.tar_extract_count(), 1);
        assert!(h3.installed_bin().exists());

        // 8. Symlinked local SHA256SUMS is rejected before calling `curl` or extracting.
        let h4 = ResolveHarness::new();
        fs::write(h4.fixtures_dir.join(archive_name), valid_tar_gz()).unwrap();
        let outside = h4.root.path().join("outside-sums");
        fs::write(&outside, format!("{digest}  {archive_name}\n")).unwrap();
        symlink(&outside, h4.action_path.join("SHA256SUMS")).unwrap();
        let mut env4 = h4.base_env();
        env4.insert("ALLOW_UNATTESTED_CHECKSUM".into(), "true".into());
        assert!(!h4.run(&env4).status.success());
        assert!(!h4.curl_log.exists(), "must fail before calling curl");
        h4.assert_zero_tar_extractions("symlinked-sha256sums");
        assert!(!h4.installed_bin().exists());
    }

    #[test]
    fn resolve_binary_rejects_unsafe_or_tampered_archives_before_extraction() {
        let archive_name = "secondchair-v0.1.0-x86_64-unknown-linux-musl.tar.gz";
        let payload = b"#!/bin/sh\necho bad\n";

        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "dotdot-traversal",
                build_tar_gz(&[TarEntry {
                    name: "../pwned",
                    mode: 0o755,
                    typeflag: b'0',
                    linkname: "",
                    data: payload,
                }]),
            ),
            (
                "nested-traversal",
                build_tar_gz(&[TarEntry {
                    name: "sub/../../pwned",
                    mode: 0o755,
                    typeflag: b'0',
                    linkname: "",
                    data: payload,
                }]),
            ),
            (
                "absolute-path",
                build_tar_gz(&[TarEntry {
                    name: "/tmp/secondchair-abs-pwned",
                    mode: 0o755,
                    typeflag: b'0',
                    linkname: "",
                    data: payload,
                }]),
            ),
            (
                "symlink-entry",
                build_tar_gz(&[TarEntry {
                    name: "secondchair",
                    mode: 0o777,
                    typeflag: b'2',
                    linkname: "/etc/passwd",
                    data: b"",
                }]),
            ),
            (
                "hardlink-entry",
                build_tar_gz(&[TarEntry {
                    name: "secondchair",
                    mode: 0o755,
                    typeflag: b'1',
                    linkname: "/etc/passwd",
                    data: b"",
                }]),
            ),
            (
                "setuid-bit",
                build_tar_gz(&[TarEntry {
                    name: "secondchair",
                    mode: 0o4755,
                    typeflag: b'0',
                    linkname: "",
                    data: payload,
                }]),
            ),
            (
                "directory-entry",
                build_tar_gz(&[TarEntry {
                    name: "secondchair/",
                    mode: 0o755,
                    typeflag: b'5',
                    linkname: "",
                    data: b"",
                }]),
            ),
            (
                "extra-file",
                build_tar_gz(&[
                    TarEntry {
                        name: "secondchair",
                        mode: 0o755,
                        typeflag: b'0',
                        linkname: "",
                        data: payload,
                    },
                    TarEntry {
                        name: "extra",
                        mode: 0o644,
                        typeflag: b'0',
                        linkname: "",
                        data: b"nope",
                    },
                ]),
            ),
            (
                "leading-dot-slash",
                build_tar_gz(&[TarEntry {
                    name: "./secondchair",
                    mode: 0o755,
                    typeflag: b'0',
                    linkname: "",
                    data: payload,
                }]),
            ),
            (
                "fifo-entry",
                build_tar_gz(&[TarEntry {
                    name: "secondchair",
                    mode: 0o644,
                    typeflag: b'6',
                    linkname: "",
                    data: b"",
                }]),
            ),
            (
                "trailing-newline-name",
                build_tar_gz(&[TarEntry {
                    name: "secondchair\n",
                    mode: 0o755,
                    typeflag: b'0',
                    linkname: "",
                    data: payload,
                }]),
            ),
            (
                "wrong-name",
                build_tar_gz(&[TarEntry {
                    name: "other",
                    mode: 0o755,
                    typeflag: b'0',
                    linkname: "",
                    data: payload,
                }]),
            ),
            ("corrupt-gzip", b"not-a-valid-gzip-stream".to_vec()),
        ];

        for (label, bytes) in cases {
            let h = ResolveHarness::new();
            // Even when `gh attestation verify` succeeds, archive inspection must fail closed.
            h.install_gh_stub(0, PINNED_SHA);
            fs::write(h.fixtures_dir.join(archive_name), bytes).unwrap();
            let out = h.run(&h.base_env());
            assert!(
                !out.status.success(),
                "expected archive `{label}` to be rejected"
            );
            h.assert_zero_tar_extractions(label);
            if label == "corrupt-gzip" {
                assert_eq!(h.tar_list_count(), 0, "gzip -t must fail before tar -tzf");
            } else {
                assert!(
                    h.tar_list_count() >= 1,
                    "expected archive `{label}` to be inspected with tar -t before rejection"
                );
            }
            assert!(
                !h.installed_bin().exists(),
                "archive `{label}` must not be installed"
            );
            assert!(
                !h.runner_temp.join("pwned").exists() && !h.root.path().join("pwned").exists(),
                "archive `{label}` escaped extraction directory"
            );
        }
    }

    #[test]
    fn resolve_binary_rejects_invalid_platform_refs_and_urls() {
        let bad_cases = [
            ("RUNNER_OS", "macOS"),
            ("RUNNER_ARCH", "X86"),
            ("ACTION_REF", ""),
            ("ACTION_REF", "main"),
            ("ACTION_REF", "v0.1.0/../v0.2.0"),
            ("ACTION_REPOSITORY", ""),
            ("ACTION_REPOSITORY", "../evil"),
            ("ACTION_REPOSITORY", "acme/.."),
            ("SERVER_URL", "http://github.com"),
            ("SERVER_URL", "https://github.com/subpath"),
            ("SERVER_URL", "https://github.com:443"),
            ("SERVER_URL", "https://ghe.example.com"),
            ("SERVER_URL", "https://.."),
            ("GH_TOKEN", ""),
            ("BUILD_FROM_SOURCE", "maybe"),
            ("ALLOW_UNATTESTED_CHECKSUM", "yes"),
        ];

        for (key, value) in bad_cases {
            let h = ResolveHarness::new();
            h.install_gh_stub(0, PINNED_SHA);
            let mut env = h.base_env();
            env.insert(key.into(), value.into());
            let out = h.run(&env);
            assert!(
                !out.status.success(),
                "expected resolve-binary to reject {key}={value:?}"
            );
            assert!(
                !h.curl_log.exists(),
                "must fail validation before calling curl for {key}={value:?}"
            );
        }
    }

    fn write_minimal_secondchair_crate(dir: &Path, message: &str) {
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"secondchair\"\nversion = \"0.1.0-alpha.1\"\nedition = \"2024\"\npublish = false\n",
        )
        .unwrap();
        fs::write(
            dir.join("Cargo.lock"),
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"secondchair\"\nversion = \"0.1.0-alpha.1\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("src").join("main.rs"),
            format!("fn main() {{ println!(\"{message}\"); }}\n"),
        )
        .unwrap();
    }

    fn write_poisoned_cargo_config(root: &Path, workspace: &Path, poison_marker: &Path) {
        fs::create_dir_all(workspace.join(".cargo")).unwrap();
        let poison_script = write_exec(
            root,
            "poison-rustc-wrapper",
            &format!("touch '{}'\nexit 99", poison_marker.display()),
        );
        let escaped_poison = poison_script.to_string_lossy().replace('\\', "\\\\");
        fs::write(
            workspace.join(".cargo").join("config.toml"),
            format!("[build]\nrustc-wrapper = \"{escaped_poison}\"\n"),
        )
        .unwrap();
    }

    /// Builds an isolated Cargo environment using a fresh temp `HOME` and
    /// `CARGO_HOME` so host-level `~/.cargo/config.toml` settings (such as a
    /// shared `[build] build-dir`) cannot cross-contaminate parallel tests,
    /// while preserving `PATH` and `RUSTUP_HOME` so `rustup` finds the toolchain.
    fn cargo_base_env(
        root: &Path,
        workspace: &Path,
        runner_temp: &Path,
        github_output: &Path,
    ) -> BTreeMap<String, String> {
        let isolated_home = root.join("home");
        let isolated_cargo_home = root.join("cargo-home");
        fs::create_dir_all(&isolated_home).unwrap();
        fs::create_dir_all(&isolated_cargo_home).unwrap();

        let host_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
        let mut env = BTreeMap::from([
            ("PATH".into(), host_path),
            ("HOME".into(), isolated_home.to_string_lossy().into_owned()),
            (
                "CARGO_HOME".into(),
                isolated_cargo_home.to_string_lossy().into_owned(),
            ),
            (
                "GITHUB_WORKSPACE".into(),
                workspace.to_string_lossy().into_owned(),
            ),
            (
                "RUNNER_TEMP".into(),
                runner_temp.to_string_lossy().into_owned(),
            ),
            (
                "GITHUB_OUTPUT".into(),
                github_output.to_string_lossy().into_owned(),
            ),
        ]);
        if let Ok(rustup_home) = std::env::var("RUSTUP_HOME") {
            env.insert("RUSTUP_HOME".into(), rustup_home);
        } else if let Ok(real_home) = std::env::var("HOME") {
            let default_rustup = PathBuf::from(real_home).join(".rustup");
            if default_rustup.is_dir() {
                env.insert(
                    "RUSTUP_HOME".into(),
                    default_rustup.to_string_lossy().into_owned(),
                );
            }
        }
        if let Ok(tmpdir) = std::env::var("TMPDIR") {
            env.insert("TMPDIR".into(), tmpdir);
        }
        env
    }

    #[test]
    fn source_fallback_uses_action_path_and_ignores_poisoned_workspace_cargo_config() {
        let root = tempdir().unwrap();
        let workspace = root.path().join("workspace");
        let action_path = root.path().join("action");
        let runner_temp = root.path().join("runner-temp");
        let github_output = root.path().join("github-output");
        let poison_marker = root.path().join("poison-triggered");

        fs::create_dir_all(&runner_temp).unwrap();
        fs::write(&github_output, "").unwrap();
        write_poisoned_cargo_config(root.path(), &workspace, &poison_marker);
        write_minimal_secondchair_crate(&action_path, "built-from-action-path");

        let base_env = cargo_base_env(root.path(), &workspace, &runner_temp, &github_output);

        // Control check: invoking cargo from `workspace` with `--manifest-path` WOULD execute the poison.
        let control = Command::new("cargo")
            .args([
                "build",
                "--release",
                "--locked",
                "--manifest-path",
                action_path.join("Cargo.toml").to_str().unwrap(),
                "--target-dir",
                runner_temp.join("control-target").to_str().unwrap(),
            ])
            .current_dir(&workspace)
            .env_clear()
            .envs(&base_env)
            .output()
            .expect("spawn cargo control");
        assert!(
            !control.status.success() && poison_marker.exists(),
            "control check must prove poisoned .cargo/config.toml triggers when cwd is GITHUB_WORKSPACE"
        );
        fs::remove_file(&poison_marker).unwrap();

        // Actual step from `action.yml` executed with `working-directory: ${{ github.action_path }}`.
        let script = action_step_script("build-binary");
        let out = run_bash_script(&script, &action_path, &base_env);
        assert!(
            out.status.success(),
            "build-binary failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !poison_marker.exists(),
            "source fallback must NOT read poisoned .cargo/config.toml from GITHUB_WORKSPACE"
        );

        let expected_bin = runner_temp
            .join("secondchair-target")
            .join("release")
            .join("secondchair");
        assert_eq!(
            fs::read_to_string(&github_output).unwrap().trim(),
            format!("binary={}", expected_bin.display())
        );
        let run_out = Command::new(&expected_bin).output().unwrap();
        assert!(run_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&run_out.stdout).trim(),
            "built-from-action-path"
        );

        // Workspace-resident CARGO_HOME (e.g. `CARGO_HOME=$GITHUB_WORKSPACE/.cargo`) and
        // caller CARGO_BUILD_TARGET / RUSTC_WRAPPER / CARGO_BUILD_RUSTC_WRAPPER overrides
        // must be isolated/cleared without touching the workspace config.
        let runner_temp_override = root.path().join("runner-temp-override");
        fs::create_dir_all(&runner_temp_override).unwrap();
        fs::write(&github_output, "").unwrap();
        let mut override_env = cargo_base_env(
            root.path(),
            &workspace,
            &runner_temp_override,
            &github_output,
        );
        override_env.insert(
            "CARGO_HOME".into(),
            workspace.join(".cargo").to_string_lossy().into_owned(),
        );
        override_env.insert("CARGO_BUILD_TARGET".into(), "wasm32-unknown-unknown".into());
        override_env.insert(
            "RUSTC_WRAPPER".into(),
            root.path()
                .join("poison-rustc-wrapper")
                .to_string_lossy()
                .into_owned(),
        );
        override_env.insert(
            "CARGO_BUILD_RUSTC_WRAPPER".into(),
            root.path()
                .join("poison-rustc-wrapper")
                .to_string_lossy()
                .into_owned(),
        );
        let out = run_bash_script(&script, &action_path, &override_env);
        assert!(
            out.status.success(),
            "build-binary failed with workspace CARGO_HOME / env overrides:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!poison_marker.exists());
        let override_bin = runner_temp_override
            .join("secondchair-target")
            .join("release")
            .join("secondchair");
        let run_out = Command::new(&override_bin).output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&run_out.stdout).trim(),
            "built-from-action-path"
        );
    }

    #[test]
    fn source_fallback_isolates_nested_and_self_workspace_actions_from_poisoned_cargo_config() {
        let root = tempdir().unwrap();
        let workspace_nested = root.path().join("workspace-nested");
        let nested_action = workspace_nested
            .join(".github")
            .join("actions")
            .join("secondchair");
        let workspace_self = root.path().join("workspace-self");
        let runner_temp_nested = root.path().join("runner-temp-nested");
        let runner_temp_self = root.path().join("runner-temp-self");
        let github_output = root.path().join("github-output");
        let poison_marker = root.path().join("poison-triggered");

        fs::create_dir_all(&runner_temp_nested).unwrap();
        fs::create_dir_all(&runner_temp_self).unwrap();
        fs::write(&github_output, "").unwrap();
        write_poisoned_cargo_config(root.path(), &workspace_nested, &poison_marker);
        write_poisoned_cargo_config(root.path(), &workspace_self, &poison_marker);
        write_minimal_secondchair_crate(&nested_action, "built-from-nested-action");
        write_minimal_secondchair_crate(&workspace_self, "built-from-root-action");

        let env_nested = cargo_base_env(
            root.path(),
            &workspace_nested,
            &runner_temp_nested,
            &github_output,
        );
        let script = action_step_script("build-binary");

        // Control check: running `cargo build` directly inside `nested_action` DOES load ancestor
        // `$GITHUB_WORKSPACE/.cargo/config.toml` and triggers the poison wrapper.
        let control = Command::new("cargo")
            .args([
                "build",
                "--release",
                "--locked",
                "--target-dir",
                runner_temp_nested
                    .join("nested-control-target")
                    .to_str()
                    .unwrap(),
            ])
            .current_dir(&nested_action)
            .env_clear()
            .envs(&env_nested)
            .output()
            .expect("spawn cargo control");
        assert!(
            !control.status.success() && poison_marker.exists(),
            "control check must prove ancestor .cargo/config.toml fires when building directly in nested action dir"
        );
        fs::remove_file(&poison_marker).unwrap();

        // 1. Nested local action (`uses: ./.github/actions/secondchair`) stages sources under RUNNER_TEMP.
        let out = run_bash_script(&script, &nested_action, &env_nested);
        assert!(
            out.status.success(),
            "nested build-binary failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !poison_marker.exists(),
            "nested source fallback must NOT load ancestor .cargo/config.toml"
        );
        let nested_bin = runner_temp_nested
            .join("secondchair-target")
            .join("release")
            .join("secondchair");
        assert_eq!(
            fs::read_to_string(&github_output).unwrap().trim(),
            format!("binary={}", nested_bin.display())
        );
        let run_out = Command::new(&nested_bin).output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&run_out.stdout).trim(),
            "built-from-nested-action"
        );

        // 2. Self-repo action (`uses: ./`) ignores `$GITHUB_WORKSPACE/.cargo/config.toml`.
        fs::write(&github_output, "").unwrap();
        let env_self = cargo_base_env(
            root.path(),
            &workspace_self,
            &runner_temp_self,
            &github_output,
        );
        let out = run_bash_script(&script, &workspace_self, &env_self);
        assert!(
            out.status.success(),
            "self-repo build-binary failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!poison_marker.exists());
        let self_bin = runner_temp_self
            .join("secondchair-target")
            .join("release")
            .join("secondchair");
        assert_eq!(
            fs::read_to_string(&github_output).unwrap().trim(),
            format!("binary={}", self_bin.display())
        );
        let run_out = Command::new(&self_bin).output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&run_out.stdout).trim(),
            "built-from-root-action"
        );

        // 3. `RUNNER_TEMP` residing inside `GITHUB_WORKSPACE` is rejected fail-closed.
        let bad_temp = workspace_nested.join("tmp");
        fs::create_dir_all(&bad_temp).unwrap();
        let bad_env = cargo_base_env(root.path(), &workspace_nested, &bad_temp, &github_output);
        let out = run_bash_script(&script, &nested_action, &bad_env);
        assert!(!out.status.success());
        assert!(!poison_marker.exists());

        // 4. Symlink inside nested `src/` is rejected before compiling.
        let outside_rs = root.path().join("outside.rs");
        fs::write(&outside_rs, "// outside\n").unwrap();
        symlink(&outside_rs, nested_action.join("src").join("link.rs")).unwrap();
        let out = run_bash_script(&script, &nested_action, &env_nested);
        assert!(!out.status.success());
        assert!(!poison_marker.exists());
    }

    struct RouteHarness {
        root: TempDir,
        bin_dir: PathBuf,
        stub_bin: PathBuf,
        invoked_marker: PathBuf,
    }

    impl RouteHarness {
        fn new() -> Self {
            let root = tempdir().unwrap();
            let bin_dir = root.path().join("bin");
            build_restricted_bin_dir(&bin_dir);
            let invoked_marker = root.path().join("invoked");
            let stub_body = format!(
                r#"set -eu
touch "{marker}"
printf 'READ_MATCH=%s\n' "$([ "${{GITHUB_TOKEN:-}}" = "{read_tok}" ] && echo yes || echo no)"
printf 'WRITE_MATCH=%s\n' "$([ "${{SECONDCHAIR_GITHUB_TOKEN:-}}" = "{write_tok}" ] && echo yes || echo no)"
printf 'ARGS:\0'
for a in "$@"; do
  printf '%s\0' "$a"
done
"#,
                marker = invoked_marker.display(),
                read_tok = READ_TOKEN,
                write_tok = WRITE_TOKEN,
            );
            let stub_bin = write_exec(root.path(), "secondchair-stub", &stub_body);
            Self {
                root,
                bin_dir,
                stub_bin,
                invoked_marker,
            }
        }

        fn run(&self, overrides: &[(&str, &str)]) -> Output {
            let _ = fs::remove_file(&self.invoked_marker);
            let mut env = BTreeMap::from([
                ("PATH".into(), self.bin_dir.to_string_lossy().into_owned()),
                (
                    "SECONDCHAIR_BIN".into(),
                    self.stub_bin.to_string_lossy().into_owned(),
                ),
                ("GITHUB_TOKEN".into(), READ_TOKEN.into()),
                ("SECONDCHAIR_GITHUB_TOKEN".into(), WRITE_TOKEN.into()),
                ("GITHUB_ACTIONS".into(), "true".into()),
                ("SC_REPO".into(), "acme/widgets".into()),
                ("SC_EVENT_NAME".into(), String::new()),
                ("SC_EVENT_ACTION".into(), String::new()),
                ("SC_PR_NUMBER".into(), String::new()),
                ("SC_COMMIT_SHA".into(), String::new()),
                ("SC_DISPATCH_MODE".into(), String::new()),
                ("SC_RESET_PROVIDER".into(), String::new()),
                ("SC_RESET_CLEAR_PENDING".into(), "false".into()),
            ]);
            for &(k, v) in overrides {
                env.insert(k.to_owned(), v.to_owned());
            }
            let script = action_step_script("run-secondchair");
            let out = run_bash_script(&script, self.root.path(), &env);
            let combined_out = String::from_utf8_lossy(&out.stdout);
            let combined_err = String::from_utf8_lossy(&out.stderr);
            for sentinel in [READ_TOKEN, WRITE_TOKEN] {
                assert!(
                    !combined_out.contains(sentinel) && !combined_err.contains(sentinel),
                    "sentinel token leaked in output!"
                );
            }
            out
        }
    }

    fn parse_recorded_args(stdout: &[u8]) -> Vec<String> {
        let needle = b"ARGS:\0";
        let start = stdout
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("missing ARGS marker")
            + needle.len();
        let rest = &stdout[start..];
        let mut args: Vec<String> = rest
            .split(|&b| b == 0)
            .map(|s| String::from_utf8(s.to_vec()).unwrap())
            .collect();
        if args.last().is_some_and(String::is_empty) {
            args.pop();
        }
        args
    }

    struct RouteCase<'a> {
        overrides: &'a [(&'a str, &'a str)],
        expected: &'a [&'a str],
        expect_read_token: bool,
    }

    #[test]
    fn route_maps_every_supported_event_and_mode_to_exact_valid_cli_args() {
        let h = RouteHarness::new();
        let cases = [
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "pull_request"),
                    ("SC_EVENT_ACTION", "opened"),
                    ("SC_PR_NUMBER", "42"),
                ],
                expected: &[
                    "dispatch",
                    "--repo",
                    "acme/widgets",
                    "--pr",
                    "42",
                    "--event-action",
                    "opened",
                ],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "pull_request"),
                    ("SC_EVENT_ACTION", "synchronize"),
                    ("SC_PR_NUMBER", "99"),
                ],
                expected: &[
                    "dispatch",
                    "--repo",
                    "acme/widgets",
                    "--pr",
                    "99",
                    "--event-action",
                    "synchronize",
                ],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "pull_request_target"),
                    ("SC_EVENT_ACTION", "ready_for_review"),
                    ("SC_PR_NUMBER", "7"),
                ],
                expected: &[
                    "dispatch",
                    "--repo",
                    "acme/widgets",
                    "--pr",
                    "7",
                    "--event-action",
                    "ready_for_review",
                ],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "issue_comment"),
                    ("SC_EVENT_ACTION", "created"),
                    ("SC_PR_NUMBER", "12"),
                ],
                expected: &["reconcile", "--repo", "acme/widgets", "--pr", "12"],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "issue_comment"),
                    ("SC_EVENT_ACTION", "edited"),
                    ("SC_PR_NUMBER", "12"),
                ],
                expected: &["reconcile", "--repo", "acme/widgets", "--pr", "12"],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "pull_request_review"),
                    ("SC_PR_NUMBER", "13"),
                ],
                expected: &["reconcile", "--repo", "acme/widgets", "--pr", "13"],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "check_run"),
                    ("SC_PR_NUMBER", "14"),
                    ("SC_COMMIT_SHA", PINNED_SHA),
                ],
                expected: &["reconcile", "--repo", "acme/widgets", "--pr", "14"],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "check_run"),
                    ("SC_PR_NUMBER", ""),
                    ("SC_COMMIT_SHA", PINNED_SHA),
                ],
                expected: &["reconcile", "--repo", "acme/widgets", "--sha", PINNED_SHA],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "check_run"),
                    ("SC_PR_NUMBER", ""),
                    ("SC_COMMIT_SHA", PINNED_SHA_64),
                ],
                expected: &[
                    "reconcile",
                    "--repo",
                    "acme/widgets",
                    "--sha",
                    PINNED_SHA_64,
                ],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[("SC_EVENT_NAME", "schedule")],
                expected: &["reconcile", "--repo", "acme/widgets", "--all-pending"],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "workflow_dispatch"),
                    ("SC_DISPATCH_MODE", "reconcile-all"),
                ],
                expected: &["reconcile", "--repo", "acme/widgets", "--all-pending"],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "workflow_dispatch"),
                    ("SC_DISPATCH_MODE", "dispatch"),
                    ("SC_PR_NUMBER", "55"),
                    ("SC_EVENT_ACTION", "opened"),
                ],
                expected: &["dispatch", "--repo", "acme/widgets", "--pr", "55"],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "workflow_dispatch"),
                    ("SC_DISPATCH_MODE", "status"),
                    ("GITHUB_TOKEN", ""),
                ],
                expected: &["status", "--repo", "acme/widgets"],
                expect_read_token: false,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "workflow_dispatch"),
                    ("SC_DISPATCH_MODE", "reset"),
                    ("SC_RESET_CLEAR_PENDING", ""),
                    ("GITHUB_TOKEN", ""),
                ],
                expected: &["reset", "--repo", "acme/widgets"],
                expect_read_token: false,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "workflow_dispatch"),
                    ("SC_DISPATCH_MODE", "reset"),
                    ("SC_RESET_PROVIDER", "coderabbit"),
                    ("SC_RESET_CLEAR_PENDING", "true"),
                ],
                expected: &[
                    "reset",
                    "--repo",
                    "acme/widgets",
                    "--provider",
                    "coderabbit",
                    "--clear-pending",
                ],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "workflow_dispatch"),
                    ("SC_DISPATCH_MODE", "reset"),
                    ("SC_RESET_PROVIDER", ""),
                    ("SC_RESET_CLEAR_PENDING", "true"),
                ],
                expected: &["reset", "--repo", "acme/widgets", "--clear-pending"],
                expect_read_token: true,
            },
        ];

        for case in cases {
            let out = h.run(case.overrides);
            assert!(
                out.status.success(),
                "case {:?} failed: stderr={}",
                case.overrides,
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(h.invoked_marker.exists());
            let stdout_text = String::from_utf8_lossy(&out.stdout);
            assert!(stdout_text.contains("WRITE_MATCH=yes"));
            if case.expect_read_token {
                assert!(stdout_text.contains("READ_MATCH=yes"));
            }
            let actual = parse_recorded_args(&out.stdout);
            let expected_vec: Vec<String> = case.expected.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(actual, expected_vec, "mismatch for {:?}", case.overrides);

            // Confirm the real `secondchair` clap parser accepts the exact emitted argv.
            let mut full_argv = vec!["secondchair".to_owned()];
            full_argv.extend(actual);
            Cli::try_parse_from_checked(&full_argv)
                .unwrap_or_else(|e| panic!("clap rejected {full_argv:?}: {e}"));
        }
    }

    #[test]
    fn route_forwards_step_summary_only_when_github_step_summary_is_safe() {
        let h = RouteHarness::new();
        let safe_summary = h.root.path().join("summary.md");
        let safe_str = safe_summary.to_str().unwrap();

        let modes = [
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "pull_request"),
                    ("SC_EVENT_ACTION", "opened"),
                    ("SC_PR_NUMBER", "42"),
                ],
                expected: &[
                    "dispatch",
                    "--repo",
                    "acme/widgets",
                    "--pr",
                    "42",
                    "--event-action",
                    "opened",
                    "--step-summary",
                ],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[("SC_EVENT_NAME", "schedule")],
                expected: &[
                    "reconcile",
                    "--repo",
                    "acme/widgets",
                    "--all-pending",
                    "--step-summary",
                ],
                expect_read_token: true,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "workflow_dispatch"),
                    ("SC_DISPATCH_MODE", "status"),
                    ("GITHUB_TOKEN", ""),
                ],
                expected: &["status", "--repo", "acme/widgets", "--step-summary"],
                expect_read_token: false,
            },
            RouteCase {
                overrides: &[
                    ("SC_EVENT_NAME", "workflow_dispatch"),
                    ("SC_DISPATCH_MODE", "reset"),
                    ("GITHUB_TOKEN", ""),
                ],
                expected: &["reset", "--repo", "acme/widgets", "--step-summary"],
                expect_read_token: false,
            },
        ];

        for case in modes {
            let mut overrides = case.overrides.to_vec();
            overrides.push(("GITHUB_STEP_SUMMARY", safe_str));
            let out = h.run(&overrides);
            assert!(
                out.status.success(),
                "mode {:?} failed: stderr={}",
                case.overrides,
                String::from_utf8_lossy(&out.stderr)
            );
            let actual = parse_recorded_args(&out.stdout);
            let expected_vec: Vec<String> = case.expected.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(actual, expected_vec);

            let mut full_argv = vec!["secondchair".to_owned()];
            full_argv.extend(actual);
            Cli::try_parse_from_checked(&full_argv)
                .unwrap_or_else(|e| panic!("clap rejected {full_argv:?}: {e}"));
        }

        // Negative cases omit `--step-summary`.
        let dir_target = h.root.path().join("summary-dir");
        fs::create_dir(&dir_target).unwrap();
        let file_target = h.root.path().join("real.md");
        fs::write(&file_target, "x").unwrap();
        let link_target = h.root.path().join("link.md");
        symlink(&file_target, &link_target).unwrap();
        let dangling_link = h.root.path().join("dangling.md");
        symlink(h.root.path().join("missing.md"), &dangling_link).unwrap();
        let trailing_slash = format!("{}/", safe_str);
        let trailing_link_slash = format!("{}/", link_target.display());
        let fifo_target = h.root.path().join("summary.fifo");
        let fifo_status = Command::new("mkfifo").arg(&fifo_target).status().unwrap();
        assert!(fifo_status.success(), "mkfifo failed");
        let crlf_path = format!("{safe_str}\r\n");

        let negative_cases: [(&str, &str); 10] = [
            ("GITHUB_STEP_SUMMARY", ""),
            ("GITHUB_STEP_SUMMARY", "relative/summary.md"),
            ("GITHUB_STEP_SUMMARY", dir_target.to_str().unwrap()),
            ("GITHUB_STEP_SUMMARY", link_target.to_str().unwrap()),
            ("GITHUB_STEP_SUMMARY", dangling_link.to_str().unwrap()),
            ("GITHUB_STEP_SUMMARY", &trailing_slash),
            ("GITHUB_STEP_SUMMARY", &trailing_link_slash),
            ("GITHUB_STEP_SUMMARY", fifo_target.to_str().unwrap()),
            ("GITHUB_STEP_SUMMARY", &crlf_path),
            ("GITHUB_ACTIONS", "false"),
        ];

        for (k, v) in negative_cases {
            let mut overrides = vec![("SC_EVENT_NAME", "schedule")];
            if k != "GITHUB_STEP_SUMMARY" {
                overrides.push(("GITHUB_STEP_SUMMARY", safe_str));
            }
            overrides.push((k, v));
            let out = h.run(&overrides);
            assert!(
                out.status.success(),
                "negative case ({k}={v:?}) failed: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let actual = parse_recorded_args(&out.stdout);
            assert_eq!(
                actual,
                vec!["reconcile", "--repo", "acme/widgets", "--all-pending"],
                "unexpected --step-summary for ({k}={v:?})"
            );
        }
    }

    #[test]
    fn route_rejects_shell_injection_and_invalid_inputs_without_invoking_binary() {
        let h = RouteHarness::new();
        let bad_cases: Vec<&[(&str, &str)]> = vec![
            &[("SC_EVENT_NAME", "")],
            &[("SC_EVENT_NAME", "push")],
            &[("SC_EVENT_NAME", "pull_request;id")],
            &[("SC_EVENT_NAME", "pull_request\n")],
            &[
                ("SC_EVENT_NAME", "pull_request"),
                ("SC_PR_NUMBER", "1"),
                ("SC_EVENT_ACTION", ""),
            ],
            &[
                ("SC_EVENT_NAME", "pull_request"),
                ("SC_PR_NUMBER", "1; touch pwned"),
                ("SC_EVENT_ACTION", "opened"),
            ],
            &[
                ("SC_EVENT_NAME", "pull_request"),
                ("SC_PR_NUMBER", "$(id)"),
                ("SC_EVENT_ACTION", "opened"),
            ],
            &[
                ("SC_EVENT_NAME", "pull_request"),
                ("SC_PR_NUMBER", "`touch pwned`"),
                ("SC_EVENT_ACTION", "opened"),
            ],
            &[
                ("SC_EVENT_NAME", "pull_request"),
                ("SC_PR_NUMBER", "0"),
                ("SC_EVENT_ACTION", "opened"),
            ],
            &[
                ("SC_EVENT_NAME", "pull_request"),
                ("SC_PR_NUMBER", "-5"),
                ("SC_EVENT_ACTION", "opened"),
            ],
            &[
                ("SC_EVENT_NAME", "pull_request"),
                ("SC_PR_NUMBER", "1\n2"),
                ("SC_EVENT_ACTION", "opened"),
            ],
            &[
                ("SC_EVENT_NAME", "pull_request"),
                ("SC_PR_NUMBER", "1"),
                ("SC_EVENT_ACTION", "--dry-run"),
            ],
            &[
                ("SC_EVENT_NAME", "pull_request"),
                ("SC_PR_NUMBER", "1"),
                ("SC_EVENT_ACTION", "opened;id"),
            ],
            &[
                ("SC_EVENT_NAME", "check_run"),
                ("SC_PR_NUMBER", ""),
                ("SC_COMMIT_SHA", ""),
            ],
            &[
                ("SC_EVENT_NAME", "check_run"),
                ("SC_PR_NUMBER", "1 --dry-run"),
                ("SC_COMMIT_SHA", PINNED_SHA),
            ],
            &[
                ("SC_EVENT_NAME", "check_run"),
                ("SC_COMMIT_SHA", "deadbeef"),
            ],
            &[
                ("SC_EVENT_NAME", "check_run"),
                ("SC_COMMIT_SHA", "0123456789ABCDEF0123456789ABCDEF01234567"),
            ],
            &[
                ("SC_EVENT_NAME", "workflow_dispatch"),
                ("SC_DISPATCH_MODE", ""),
            ],
            &[
                ("SC_EVENT_NAME", "workflow_dispatch"),
                ("SC_DISPATCH_MODE", "unknown"),
            ],
            &[
                ("SC_EVENT_NAME", "workflow_dispatch"),
                ("SC_DISPATCH_MODE", "dispatch"),
                ("SC_PR_NUMBER", ""),
            ],
            &[
                ("SC_EVENT_NAME", "workflow_dispatch"),
                ("SC_DISPATCH_MODE", "reset"),
                ("SC_RESET_PROVIDER", "none"),
            ],
            &[
                ("SC_EVENT_NAME", "workflow_dispatch"),
                ("SC_DISPATCH_MODE", "reset"),
                ("SC_RESET_PROVIDER", "--help"),
            ],
            &[
                ("SC_EVENT_NAME", "workflow_dispatch"),
                ("SC_DISPATCH_MODE", "reset"),
                ("SC_RESET_PROVIDER", "cr;id"),
            ],
            &[
                ("SC_EVENT_NAME", "workflow_dispatch"),
                ("SC_DISPATCH_MODE", "reset"),
                ("SC_RESET_PROVIDER", "CodeRabbit"),
            ],
            &[
                ("SC_EVENT_NAME", "workflow_dispatch"),
                ("SC_DISPATCH_MODE", "reset"),
                ("SC_RESET_CLEAR_PENDING", "yes"),
            ],
            &[
                ("SC_EVENT_NAME", "workflow_dispatch"),
                ("SC_DISPATCH_MODE", "reset"),
                ("SC_RESET_CLEAR_PENDING", "true;id"),
            ],
            &[("SC_EVENT_NAME", "schedule"), ("SC_REPO", "acme/../evil")],
            &[
                ("SC_EVENT_NAME", "schedule"),
                ("SC_REPO", "acme/widgets;id"),
            ],
            &[("SC_EVENT_NAME", "schedule"), ("GITHUB_TOKEN", "")],
            &[
                ("SC_EVENT_NAME", "workflow_dispatch"),
                ("SC_DISPATCH_MODE", "status"),
                ("SECONDCHAIR_GITHUB_TOKEN", ""),
            ],
        ];

        for overrides in bad_cases {
            let out = h.run(overrides);
            assert!(
                !out.status.success(),
                "expected rejection for {overrides:?}"
            );
            assert!(
                !h.invoked_marker.exists(),
                "binary must NOT be invoked for rejected input {overrides:?}"
            );
            assert!(
                !h.root.path().join("pwned").exists(),
                "shell command must NOT execute for {overrides:?}"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !stderr.contains("touch pwned") && !stderr.contains("$(id)"),
                "raw untrusted input must not be echoed to logs: {stderr}"
            );
        }
    }
}

/// Every `uses:` in this repo's own workflows must pin a full 40-char commit SHA
/// (supply-chain hardening required before `v0.1.0`; tags like `@v6` can be moved).
#[test]
fn repo_workflows_pin_all_actions_to_full_commit_shas() {
    let workflows = workflow_files();
    assert!(!workflows.is_empty(), "expected at least one workflow file");
    let mut seen = 0;
    for path in workflows {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = fs::read_to_string(&path).unwrap();
        for line in text.lines() {
            let trimmed = line.trim_start().trim_start_matches("- ");
            let Some(rest) = trimmed.strip_prefix("uses: ") else {
                continue;
            };
            seen += 1;
            let target = rest.split_whitespace().next().unwrap();
            let (_, git_ref) = target
                .rsplit_once('@')
                .unwrap_or_else(|| panic!("{name}: `uses: {target}` has no `@ref`"));
            assert!(
                git_ref.len() == 40
                    && git_ref
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "{name}: `uses: {target}` must pin a full 40-char lowercase commit SHA"
            );
        }
    }
    assert!(seen > 0, "expected at least one `uses:` across workflows");
}

#[test]
fn doc_parity_guardrails_match_v0_2_1_contracts() {
    use std::process::Command;

    let root = repo_root();

    // 1. `action.yml` documents `Pull requests (read/write)` on `github-write-token`.
    let action_yaml = fs::read_to_string(root.join("action.yml")).expect("read action.yml");
    let mut in_write_token = false;
    let mut write_token_desc = None;
    for line in action_yaml.lines() {
        let trimmed = line.trim();
        if line.starts_with("  github-write-token:") {
            in_write_token = true;
            continue;
        }
        if in_write_token {
            if let Some(desc) = trimmed.strip_prefix("description:") {
                write_token_desc = Some(desc.trim().to_owned());
                break;
            }
            if !line.starts_with("    ") && !trimmed.is_empty() {
                break;
            }
        }
    }
    let write_token_desc =
        write_token_desc.expect("missing `description:` under `github-write-token` in action.yml");
    assert!(
        write_token_desc.contains("Variables (read/write)")
            && write_token_desc.contains("Issues (read/write)")
            && write_token_desc.contains("Pull requests (read/write)"),
        "action.yml github-write-token description must list Variables, Issues, and Pull requests (read/write); got: {write_token_desc}"
    );

    // 2. `skills/secondchair/SKILL.md` mentions `agy-cli`, `codex-cli`, and `cubic-cli` for `--fresh` and `--instructions`.
    let skill_md = fs::read_to_string(root.join("skills/secondchair/SKILL.md"))
        .expect("read skills/secondchair/SKILL.md");
    let runtime_flags_line = skill_md
        .lines()
        .find(|line| line.contains("--fresh") && line.contains("--instructions"))
        .expect("skills/secondchair/SKILL.md must describe --fresh and --instructions");
    assert!(
        runtime_flags_line.contains("`agy-cli`, `codex-cli`, and `cubic-cli` are natively fresh")
            && runtime_flags_line.contains("`greptile-cli` ignores `--fresh`")
            && runtime_flags_line.contains(
                "for `coderabbit-cli`, `greptile-cli`, `cubic-cli`, `agy-cli`, and `codex-cli`"
            ),
        "skills/secondchair/SKILL.md runtime-flags line drifted: {runtime_flags_line}"
    );
    assert!(
        !runtime_flags_line.contains("`command`/`agy-cli` ignore"),
        "skills/secondchair/SKILL.md must not claim agy-cli ignores --fresh/--instructions"
    );

    // 3. `README.md` lists `greptile-cli`, `cubic-cli`, and `codex-cli` alongside `coderabbit-cli`, `agy-cli`, and `command`.
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    let supported_section = readme
        .split("## Supported Reviewers")
        .nth(1)
        .and_then(|rest| rest.split("\n## ").next())
        .expect("README.md missing `## Supported Reviewers` section");
    for cli in [
        "`coderabbit-cli`",
        "`greptile-cli`",
        "`cubic-cli`",
        "`agy-cli`",
        "`codex-cli`",
        "`command`",
    ] {
        assert!(
            supported_section.contains(cli),
            "README.md Supported Reviewers table missing {cli}"
        );
    }

    // 4. `deny.toml` and `AGENTS.md` do not claim `Cargo.toml` lacks a `license` field.
    let deny_toml = fs::read_to_string(root.join("deny.toml")).expect("read deny.toml");
    let agents_md = fs::read_to_string(root.join("AGENTS.md")).expect("read AGENTS.md");
    let cargo_toml = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(
        cargo_toml.lines().any(|l| l.trim() == "license = \"MIT\""),
        "expected license = \"MIT\" in Cargo.toml"
    );
    for (name, text) in [("deny.toml", &deny_toml), ("AGENTS.md", &agents_md)] {
        let lower = text.to_ascii_lowercase();
        for forbidden in [
            "no crate license",
            "no crate `license`",
            "do not add a license",
            "no license",
        ] {
            assert!(
                !lower.contains(forbidden),
                "{name} must not claim Cargo.toml lacks a license (matched {forbidden:?})"
            );
        }
    }

    // 5. `secondchair --help` documents every exit code constant in `src/error.rs` plus 130/143.
    let error_rs = fs::read_to_string(root.join("src/error.rs")).expect("read src/error.rs");
    let mut in_exit_code_mod = false;
    let mut expected_codes = BTreeSet::new();
    for line in error_rs.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("pub mod exit_code") {
            in_exit_code_mod = true;
            continue;
        }
        if in_exit_code_mod {
            if trimmed == "}" {
                break;
            }
            if let Some(after_eq) = trimmed.split_once('=').map(|(_, rhs)| rhs) {
                let code = after_eq.trim().trim_end_matches(';');
                assert!(
                    !code.is_empty() && code.bytes().all(|b| b.is_ascii_digit()),
                    "unexpected exit_code constant value: {line:?}"
                );
                expected_codes.insert(code.to_owned());
            }
        }
    }
    assert!(
        expected_codes.len() >= 8,
        "expected at least 8 exit_code constants in src/error.rs, got {expected_codes:?}"
    );
    expected_codes.insert("130".to_owned());
    expected_codes.insert("143".to_owned());

    let help_out = Command::new(env!("CARGO_BIN_EXE_secondchair"))
        .arg("--help")
        .output()
        .expect("run secondchair --help");
    assert!(help_out.status.success(), "secondchair --help failed");
    let help_text = String::from_utf8(help_out.stdout).expect("utf-8 help output");
    let exit_section = help_text
        .split("Exit codes:")
        .nth(1)
        .expect("secondchair --help must contain an `Exit codes:` section");
    let documented_codes: BTreeSet<String> = exit_section
        .lines()
        .filter_map(|line| {
            let token = line.split_whitespace().next()?;
            token
                .bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| token.to_owned())
        })
        .collect();
    let missing_codes: Vec<&String> = expected_codes.difference(&documented_codes).collect();
    assert!(
        missing_codes.is_empty(),
        "secondchair --help is missing exit codes {missing_codes:?} (documented: {documented_codes:?})"
    );

    // 6. Every tracked file under `src/`, `tests/`, and `skills/` appears in AGENTS.md's
    // file tree, and every file listed in that tree exists on disk.
    let tree_block = agents_md
        .split("```text\n")
        .nth(1)
        .and_then(|rest| rest.split("\n```").next())
        .expect("AGENTS.md missing ```text file tree block");
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut listed_files = BTreeSet::new();
    for raw_line in tree_block.lines() {
        let without_comment = if raw_line.trim_start().starts_with('#') {
            ""
        } else {
            raw_line.split(" #").next().unwrap_or(raw_line).trim_end()
        };
        if without_comment.trim().is_empty() {
            continue;
        }
        let indent = without_comment.bytes().take_while(|&b| b == b' ').count();
        let entry = &without_comment[indent..];
        while stack.last().is_some_and(|(lvl, _)| *lvl >= indent) {
            stack.pop();
        }
        let prefix = stack.last().map_or("", |(_, p)| p.as_str());
        let full_path = format!("{prefix}{entry}");
        if entry.ends_with('/') {
            stack.push((indent, full_path));
        } else {
            assert!(
                root.join(&full_path).is_file(),
                "AGENTS.md file tree lists non-existent file `{full_path}`"
            );
            listed_files.insert(full_path);
        }
    }
    assert!(
        listed_files.contains("LICENSE")
            && listed_files.contains("skills/secondchair/SKILL.md")
            && listed_files.contains("src/local/agy_cli.rs"),
        "AGENTS.md file tree parser produced unexpected file set"
    );

    let git_out = Command::new("git")
        .current_dir(&root)
        .args(["ls-files", "-z", "src", "tests", "skills"])
        .output()
        .expect("run git ls-files");
    assert!(git_out.status.success(), "git ls-files failed");
    let tracked_files: BTreeSet<String> = String::from_utf8(git_out.stdout)
        .expect("utf-8 git ls-files")
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    assert!(
        !tracked_files.is_empty(),
        "expected tracked files under src/, tests/, skills/"
    );
    let missing_from_tree: Vec<&String> = tracked_files.difference(&listed_files).collect();
    assert!(
        missing_from_tree.is_empty(),
        "AGENTS.md file tree omits tracked files: {missing_from_tree:?}"
    );
}
