//! A `.env` parser that keeps values as written: quotes and escapes are handled exactly like
//! [`dotenvy`] 0.15, but `$VAR` / `${VAR}` are **not** expanded.
//!
//! Commands that read a file to rewrite it (`encrypt`, `decrypt`, `sync`, `rotate`, `get`, ...)
//! must use this parser: with dotenvy's substitution a value such as `pa$$word` or `$HOME/bin`
//! would be changed before it is encrypted, and the original could never be recovered
//! (review §1.1). Variable expansion is only applied when loading (`run` / the library), with
//! [`parse_expanded`]: encrypted values are decrypted first, so references expand to plaintext.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use dotenvy::{Error, Result};

/// Iterate the `(key, raw value)` entries of `reader`, without variable expansion.
pub fn from_read_iter<R: Read>(reader: R) -> Iter<R> {
    Iter {
        lines: QuotedLines {
            buf: BufReader::new(reader),
        },
    }
}

/// Iterate the `(key, raw value)` entries of the file at `path`, without variable expansion.
pub fn from_path_iter<P: AsRef<Path>>(path: P) -> Result<Iter<File>> {
    Ok(from_read_iter(File::open(path).map_err(Error::Io)?))
}

/// Parse `content` into `(key, raw value)` entries in file order, without variable expansion.
pub fn parse_str(content: &str) -> Result<Vec<(String, String)>> {
    from_read_iter(content.as_bytes()).collect()
}

pub struct Iter<R> {
    lines: QuotedLines<BufReader<R>>,
}

impl<R: Read> Iterator for Iter<R> {
    type Item = Result<(String, String)>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let line = match self.lines.next()? {
                Ok(line) => line,
                Err(err) => return Some(Err(err)),
            };
            match parse_line(&line) {
                Ok(Some(entry)) => return Some(Ok(entry)),
                Ok(None) => {}
                Err(err) => return Some(Err(err)),
            }
        }
    }
}

struct QuotedLines<B> {
    buf: B,
}

enum ParseState {
    Complete,
    Escape,
    StrongOpen,
    StrongOpenEscape,
    WeakOpen,
    WeakOpenEscape,
    Comment,
    WhiteSpace,
}

fn eval_end_state(prev_state: ParseState, buf: &str) -> (usize, ParseState) {
    let mut cur_state = prev_state;
    let mut cur_pos: usize = 0;
    for (pos, c) in buf.char_indices() {
        cur_pos = pos;
        cur_state = match cur_state {
            ParseState::WhiteSpace => match c {
                '#' => return (cur_pos, ParseState::Comment),
                '\\' => ParseState::Escape,
                '"' => ParseState::WeakOpen,
                '\'' => ParseState::StrongOpen,
                _ => ParseState::Complete,
            },
            ParseState::Escape => ParseState::Complete,
            ParseState::Complete => match c {
                c if c.is_whitespace() && c != '\n' && c != '\r' => ParseState::WhiteSpace,
                '\\' => ParseState::Escape,
                '"' => ParseState::WeakOpen,
                '\'' => ParseState::StrongOpen,
                _ => ParseState::Complete,
            },
            ParseState::WeakOpen => match c {
                '\\' => ParseState::WeakOpenEscape,
                '"' => ParseState::Complete,
                _ => ParseState::WeakOpen,
            },
            ParseState::WeakOpenEscape => ParseState::WeakOpen,
            ParseState::StrongOpen => match c {
                '\\' => ParseState::StrongOpenEscape,
                '\'' => ParseState::Complete,
                _ => ParseState::StrongOpen,
            },
            ParseState::StrongOpenEscape => ParseState::StrongOpen,
            ParseState::Comment => unreachable!("comments return early"),
        };
    }
    (cur_pos, cur_state)
}

impl<B: BufRead> Iterator for QuotedLines<B> {
    type Item = Result<String>;

    fn next(&mut self) -> Option<Result<String>> {
        let mut buf = String::new();
        let mut cur_state = ParseState::Complete;
        loop {
            let buf_pos = buf.len();
            match self.buf.read_line(&mut buf) {
                Ok(0) => {
                    return match cur_state {
                        ParseState::Complete => None,
                        _ => {
                            let len = buf.len();
                            Some(Err(Error::LineParse(buf, len)))
                        }
                    };
                }
                Ok(_) => {
                    if buf.trim_start().starts_with('#') {
                        return Some(Ok(String::new()));
                    }
                    let (cur_pos, state) = eval_end_state(cur_state, &buf[buf_pos..]);
                    cur_state = state;
                    match cur_state {
                        ParseState::Complete => {
                            if buf.ends_with('\n') {
                                buf.pop();
                                if buf.ends_with('\r') {
                                    buf.pop();
                                }
                            }
                            return Some(Ok(buf));
                        }
                        ParseState::Comment => {
                            buf.truncate(buf_pos + cur_pos);
                            return Some(Ok(buf));
                        }
                        _ => {}
                    }
                }
                Err(e) => return Some(Err(Error::Io(e))),
            }
        }
    }
}

fn parse_line(original_line: &str) -> Result<Option<(String, String)>> {
    parse_line_with(original_line, parse_value)
}

/// `parse_line` with the value parsed by `parse_value`
fn parse_line_with(
    original_line: &str,
    parse_value: impl FnOnce(&str) -> Result<String>,
) -> Result<Option<(String, String)>> {
    let err = |pos: usize| Error::LineParse(original_line.into(), pos);
    let mut line = original_line.trim_end();
    let mut pos = 0usize;
    let skip_whitespace = |line: &mut &str, pos: &mut usize| {
        let index = line
            .find(|c: char| !c.is_whitespace())
            .unwrap_or(line.len());
        *pos += index;
        *line = &line[index..];
    };
    let parse_key = |line: &mut &str, pos: &mut usize| -> Result<String> {
        if !line.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            return Err(err(*pos));
        }
        let index = line
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .unwrap_or(line.len());
        *pos += index;
        let key = line[..index].to_owned();
        *line = &line[index..];
        Ok(key)
    };
    let expect_equal = |line: &mut &str, pos: &mut usize| -> Result<()> {
        if !line.starts_with('=') {
            return Err(err(*pos));
        }
        *line = &line[1..];
        *pos += 1;
        Ok(())
    };

    skip_whitespace(&mut line, &mut pos);
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    let mut key = parse_key(&mut line, &mut pos)?;
    skip_whitespace(&mut line, &mut pos);
    // `export` is either an optional prefix or a key itself
    if key == "export" {
        if expect_equal(&mut line, &mut pos).is_err() {
            key = parse_key(&mut line, &mut pos)?;
            skip_whitespace(&mut line, &mut pos);
            expect_equal(&mut line, &mut pos)?;
        }
    } else {
        expect_equal(&mut line, &mut pos)?;
    }
    skip_whitespace(&mut line, &mut pos);
    if line.is_empty() || line.starts_with('#') {
        return Ok(Some((key, String::new())));
    }
    Ok(Some((key, parse_value(line)?)))
}

/// Parse the entries of `reader` like [`dotenvy`] 0.15 when loading: `$VAR` / `${VAR}` are
/// substituted, with dotenvy's rules (the process environment through `env_lookup` first, then
/// the entries above in the file; single quotes and `\$` keep a `$` literal).
///
/// The raw value of every entry (as [`from_read_iter`] gives it) is first passed to `literal`:
/// when it returns `Some(value)`, that value is the entry's value as is, without substitution, and
/// later references to the key see it. This is how encrypted values are decrypted *before* they
/// are referenced, so `URL=https://u:${SECRET}@host` gets the plaintext of `SECRET`, never its
/// ciphertext (review §1.1).
pub fn parse_expanded<R: Read>(
    mut reader: R,
    env_lookup: impl Fn(&str) -> Option<String>,
    mut literal: impl FnMut(&str, &str) -> Result<Option<String>>,
) -> Result<Vec<(String, String)>> {
    let mut content = String::new();
    reader.read_to_string(&mut content).map_err(Error::Io)?;
    // dotenvy skips a UTF-8 BOM at the start
    let content = content.strip_prefix('\u{feff}').unwrap_or(&content);
    let mut substitution_data: HashMap<String, String> = HashMap::new();
    let mut items = Vec::new();
    let lines = QuotedLines {
        buf: BufReader::new(content.as_bytes()),
    };
    for line in lines {
        let line = line?;
        let Some((key, raw_value)) = parse_line(&line)? else {
            continue;
        };
        let value = match literal(&key, &raw_value)? {
            Some(value) => value,
            None => {
                let resolve = |name: &str| {
                    env_lookup(name)
                        .or_else(|| substitution_data.get(name).cloned())
                        .unwrap_or_default()
                };
                parse_line_with(&line, |input| parse_value_substituted(input, &resolve))?
                    .map(|(_, value)| value)
                    .unwrap_or_default()
            }
        };
        substitution_data.insert(key.clone(), value.clone());
        items.push((key, value));
    }
    Ok(items)
}

#[derive(PartialEq, Eq)]
enum SubstitutionMode {
    None,
    Block,
    EscapedBlock,
}

/// dotenvy 0.15's `parse_value`, with substitution: `resolve` gives the value of a name.
/// Kept as is, quirks included (`$NAME` takes alphanumeric characters only, `_` ends it).
fn parse_value_substituted(input: &str, resolve: &dyn Fn(&str) -> String) -> Result<String> {
    let mut strong_quote = false; // '
    let mut weak_quote = false; // "
    let mut escaped = false;
    let mut expecting_end = false;
    let mut output = String::new();
    let mut substitution_mode = SubstitutionMode::None;
    let mut substitution_name = String::new();

    for (index, c) in input.chars().enumerate() {
        if expecting_end {
            if c == ' ' || c == '\t' {
                continue;
            } else if c == '#' {
                break;
            } else {
                return Err(Error::LineParse(input.to_owned(), index));
            }
        } else if escaped {
            match c {
                '\\' | '\'' | '"' | '$' | ' ' => output.push(c),
                'n' => output.push('\n'),
                _ => return Err(Error::LineParse(input.to_owned(), index)),
            }
            escaped = false;
        } else if strong_quote {
            if c == '\'' {
                strong_quote = false;
            } else {
                output.push(c);
            }
        } else if substitution_mode != SubstitutionMode::None {
            if c.is_alphanumeric() {
                substitution_name.push(c);
            } else {
                match substitution_mode {
                    SubstitutionMode::None => unreachable!(),
                    SubstitutionMode::Block => {
                        if c == '{' && substitution_name.is_empty() {
                            substitution_mode = SubstitutionMode::EscapedBlock;
                        } else {
                            output.push_str(&resolve(&std::mem::take(&mut substitution_name)));
                            if c == '$' {
                                substitution_mode = SubstitutionMode::Block;
                            } else {
                                substitution_mode = SubstitutionMode::None;
                                output.push(c);
                            }
                        }
                    }
                    SubstitutionMode::EscapedBlock => {
                        if c == '}' {
                            substitution_mode = SubstitutionMode::None;
                            output.push_str(&resolve(&std::mem::take(&mut substitution_name)));
                        } else {
                            substitution_name.push(c);
                        }
                    }
                }
            }
        } else if c == '$' {
            substitution_mode = SubstitutionMode::Block;
        } else if weak_quote {
            if c == '"' {
                weak_quote = false;
            } else if c == '\\' {
                escaped = true;
            } else {
                output.push(c);
            }
        } else if c == '\'' {
            strong_quote = true;
        } else if c == '"' {
            weak_quote = true;
        } else if c == '\\' {
            escaped = true;
        } else if c == ' ' || c == '\t' {
            expecting_end = true;
        } else {
            output.push(c);
        }
    }

    if substitution_mode == SubstitutionMode::EscapedBlock || strong_quote || weak_quote {
        let len = input.len();
        Err(Error::LineParse(input.to_owned(), len.saturating_sub(1)))
    } else {
        output.push_str(&resolve(&substitution_name));
        Ok(output)
    }
}

/// dotenvy's value rules (quotes, `\` escapes, trailing ` #comment`), minus `$` substitution.
fn parse_value(input: &str) -> Result<String> {
    let mut strong_quote = false; // '
    let mut weak_quote = false; // "
    let mut escaped = false;
    let mut expecting_end = false;
    let mut output = String::new();

    for (index, c) in input.chars().enumerate() {
        if expecting_end {
            if c == ' ' || c == '\t' {
                continue;
            } else if c == '#' {
                break;
            } else {
                return Err(Error::LineParse(input.to_owned(), index));
            }
        } else if escaped {
            match c {
                '\\' | '\'' | '"' | '$' | ' ' => output.push(c),
                'n' => output.push('\n'),
                _ => return Err(Error::LineParse(input.to_owned(), index)),
            }
            escaped = false;
        } else if strong_quote {
            if c == '\'' {
                strong_quote = false;
            } else {
                output.push(c);
            }
        } else if weak_quote {
            if c == '"' {
                weak_quote = false;
            } else if c == '\\' {
                escaped = true;
            } else {
                output.push(c);
            }
        } else if c == '\'' {
            strong_quote = true;
        } else if c == '"' {
            weak_quote = true;
        } else if c == '\\' {
            escaped = true;
        } else if c == ' ' || c == '\t' {
            expecting_end = true;
        } else {
            output.push(c);
        }
    }

    if strong_quote || weak_quote {
        let len = input.len();
        Err(Error::LineParse(input.to_owned(), len.saturating_sub(1)))
    } else {
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(content: &str, key: &str) -> String {
        parse_str(content)
            .unwrap()
            .into_iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
            .unwrap()
    }

    #[test]
    fn test_no_variable_expansion() {
        let content = "A=pa$$word\nB=\"pa$word\"\nC=$HOME/bin\nD=${X}y\nE='$HOME'\nF=\"${HOME}\"\n";
        assert_eq!(get(content, "A"), "pa$$word");
        assert_eq!(get(content, "B"), "pa$word");
        assert_eq!(get(content, "C"), "$HOME/bin");
        assert_eq!(get(content, "D"), "${X}y");
        assert_eq!(get(content, "E"), "$HOME");
        assert_eq!(get(content, "F"), "${HOME}");
    }

    #[test]
    fn test_same_rules_as_dotenvy_without_dollar() {
        let content = r#"
KEY=1
KEY2="2"
KEY3='3'
KEY4='fo ur'
KEY5="fi ve"
KEY6=s\ ix
KEY7=
KEY8=
KEY9=   # foo
KEY10  ="whitespace before ="
KEY11=    "whitespace after ="
export="export as key"
export   SHELL_LOVER=1
ESC="a\"b\\c\nd"
INLINE=v # comment
MULTI="line1
line2"
SQ='it''s'
"#;
        let expected: Vec<(String, String)> = dotenvy::from_read_iter(content.as_bytes())
            .collect::<Result<_>>()
            .unwrap();
        assert_eq!(parse_str(content).unwrap(), expected);
    }

    #[test]
    fn test_escaped_dollar_and_errors() {
        assert_eq!(get(r#"A="\$HOME""#, "A"), "$HOME");
        assert!(parse_str("A=\"open\n").is_err());
        assert!(parse_str("A=v w\n").is_err());
        assert!(parse_str("1A=v\n").is_err());
    }
}
