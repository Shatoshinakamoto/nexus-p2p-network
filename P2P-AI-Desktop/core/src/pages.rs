//! pages -- the desktop app's "Shared pages": the closed list of what the page can ask of `p2phost page`
//! (docs/features/shared-pages.md and shared-tables.md; plan rows DSV-30 to DSV-32, DSV-35 and DSV-38).
//!
//! Purpose: turn one action of the view into the fixed argument list of the program and what it reads on standard input.
//!
//! Inputs and trust boundaries: actions from the webview (titles, texts, invite codes that a person pasted). `p2phost` checks
//! every value again. Output: arguments and input for one short run; the Tauri shell starts it.
//!
//! Security controls:
//!   * A closed enum and closed structs: unknown names are refused (CWE-20, CWE-915).
//!   * Values go as one `--name=value` argument, so none can become an option (CWE-88); no shell (CWE-78).
//!   * An export goes to a new file in a folder that the person picked; the name is made of plain letters only (CWE-22, CWE-73).
//!   * An invite code is a secret and text is private: both go over standard input, never into the argument list, which other
//!     programs on the computer can read (CWE-214).
//!
//! Dependencies: serde, serde_json (already in the crate).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

use crate::hosting::word_ok;

/// Most bytes of a pasted text or a list of changes (p2phost has the same limit).
const MAX_INPUT: usize = 16 << 20;

/// The content of one block of a page.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub kind: String,
    pub text: String,
    #[serde(default)]
    pub indent: u8,
    #[serde(default)]
    pub done: bool,
}

/// The named fields of a part of a table or a canvas (a row, a view, a shape). `p2phost` knows which are allowed.
type Fields = BTreeMap<String, String>;

/// One change; the names are those of `p2phost page edit`. A page has blocks, a table and a canvas have parts with fields.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum Edit {
    Title {
        title: String,
    },
    Add {
        after: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        block: Option<Block>,
        #[serde(skip_serializing_if = "Option::is_none")]
        is: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        fields: Option<Fields>,
    },
    Set {
        id: String,
        #[serde(default)]
        rev: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        block: Option<Block>,
        #[serde(skip_serializing_if = "Option::is_none")]
        fields: Option<Fields>,
    },
    Move {
        id: String,
        after: String,
    },
    Remove {
        id: String,
        #[serde(default)]
        rev: String,
    },
}

/// What a document is.
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Page,
    Table,
    Canvas,
}

/// The files an export can write.
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Md,
    Html,
    Csv,
    Svg,
}

/// What the page can ask for. Everything else is refused by serde.
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    List {},
    /// Starts a page from Markdown, a table from CSV text, or a canvas. `text` may be empty.
    New {
        kind: Kind,
        title: String,
        name: String,
        text: String,
    },
    Show {
        page: String,
    },
    Edit {
        page: String,
        edits: Vec<Edit>,
    },
    Sync {
        page: String,
    },
    Invite {
        page: String,
        name: String,
        editor: bool,
    },
    Join {
        code: String,
    },
    RemoveMember {
        page: String,
        member: String,
    },
    /// Returns the page or table as Markdown.
    Export {
        page: String,
    },
    /// Writes a new file into a folder that the person picked. `part` is a view or a frame, or empty for everything.
    Save {
        page: String,
        folder: String,
        title: String,
        format: Format,
        part: String,
    },
    /// Makes a release of a site that shows the page. Nothing is sent.
    Publish {
        page: String,
        site: String,
        part: String,
    },
    /// Returns the code of an open form of a table.
    Form {
        page: String,
        form: String,
    },
    /// Shows the form behind a code, or sends the answers when there are any.
    Fill {
        code: String,
        cells: Option<Fields>,
    },
    Leave {
        page: String,
        force: bool,
    },
}

/// The file name of an export: letters, digits and hyphens of the title, so it is one plain name on every system (CWE-22).
fn file_name(title: &str, format: Format) -> String {
    let words: Vec<String> = title
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect();
    let name: String = words.join("-").chars().take(60).collect();
    let end = match format {
        Format::Md => "md",
        Format::Html => "html",
        Format::Csv => "csv",
        Format::Svg => "svg",
    };
    // A fixed word in front: Windows gives names such as "con" and "nul" to devices.
    format!("nexus-{name}.{end}").replace("-.", ".")
}

/// The most base64 text of a PNG picture that is taken: about 24 MB of file.
const MAX_PNG_TEXT: usize = 32 * 1024 * 1024;

/// Writes a picture of a canvas that the webview drew (canvasPng.ts) as a new file in `folder`, and returns its path.
///
/// `folder`: a full path from the system's folder dialog. `title`: names the file. `data`: the PNG file as base64 text.
/// Errors: a plain sentence for the person.
///
/// Security: the name comes from letters and digits of the title only (CWE-22); the file is made with `create_new`, so
/// nothing is ever written over (CWE-73); the text is limited and must decode to a PNG (CWE-400, CWE-434).
pub fn write_png(folder: &str, title: &str, data: &str) -> Result<String, String> {
    use base64::Engine as _;
    if !Path::new(folder).is_absolute() {
        return Err("choose a folder for the file".into());
    }
    if data.len() > MAX_PNG_TEXT {
        return Err("the picture is too large; save one frame at a time".into());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|_| "the picture cannot be read")?;
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err("the picture cannot be read".into());
    }
    let name = file_name(title, Format::Svg);
    let path = Path::new(folder).join(format!("{}.png", name.trim_end_matches(".svg")));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                "a file with this name is already there; nothing was written over".to_string()
            }
            _ => "the file could not be written in this folder".to_string(),
        })?;
    std::io::Write::write_all(&mut file, &bytes)
        .map_err(|_| "the file could not be written in this folder")?;
    Ok(path.to_string_lossy().into_owned())
}

/// The arguments of `a` and what goes to the program's standard input.
///
/// Errors: a plain sentence for the person.
pub fn call(a: &Action, home: &Path) -> Result<(Vec<String>, Vec<u8>), String> {
    let home = home
        .to_str()
        .ok_or("the settings folder's name is not plain text")?;
    let mut input = Vec::new();
    let out;
    let (verb, page, more): (&str, Option<&String>, Vec<(&str, &str)>) = match a {
        Action::List {} => ("list", None, vec![]),
        Action::New {
            kind,
            title,
            name,
            text,
        } => {
            input = text.clone().into_bytes();
            let mut v = vec![("title", title.as_str()), ("as", name)];
            match kind {
                Kind::Page => v.push(("file", "-")),
                Kind::Table if text.trim().is_empty() => v.push(("kind", "table")),
                Kind::Table => v.extend([("kind", "table"), ("file", "-")]),
                Kind::Canvas => v.push(("kind", "canvas")),
            }
            ("new", None, v)
        }
        Action::Show { page } => ("show", Some(page), vec![]),
        Action::Edit { page, edits } => {
            input = serde_json::to_vec(edits).map_err(|_| "the changes cannot be sent")?;
            ("edit", Some(page), vec![])
        }
        Action::Sync { page } => ("sync", Some(page), vec![]),
        Action::Invite { page, name, editor } => (
            "invite",
            Some(page),
            vec![
                ("name", name),
                ("role", if *editor { "editor" } else { "reader" }),
            ],
        ),
        Action::Join { code } => {
            input = code.clone().into_bytes();
            ("join", None, vec![])
        }
        Action::RemoveMember { page, member } => ("remove", Some(page), vec![("member", member)]),
        Action::Export { page } => ("export", Some(page), vec![]),
        Action::Save {
            page,
            folder,
            title,
            format,
            part,
        } => {
            // SECURITY: a full path from the system's own dialog; p2phost never writes over a file (CWE-73).
            if !Path::new(folder).is_absolute() {
                return Err("choose a folder for the file".into());
            }
            out = Path::new(folder)
                .join(file_name(title, *format))
                .to_str()
                .ok_or("the folder's name is not plain text")?
                .to_string();
            let mut v = vec![("out", out.as_str())];
            if !part.is_empty() {
                v.push(("part", part));
            }
            ("export", Some(page), v)
        }
        Action::Publish { page, site, part } => {
            let mut v = vec![("site", site.as_str())];
            if !part.is_empty() {
                v.push(("part", part));
            }
            ("publish", Some(page), v)
        }
        Action::Form { page, form } => ("form", Some(page), vec![("form", form)]),
        Action::Fill { code, cells } => {
            let mut v = serde_json::json!({ "code": code });
            if let Some(c) = cells {
                v["cells"] = serde_json::json!(c);
            }
            input = v.to_string().into_bytes();
            ("fill", None, vec![])
        }
        Action::Leave { page, force } => (
            "leave",
            Some(page),
            if *force {
                vec![("force", "true")]
            } else {
                vec![]
            },
        ),
    };
    if input.len() > MAX_INPUT {
        return Err("this text is longer than 16 MiB".into());
    }
    let mut v = vec!["page".to_string(), verb.to_string()];
    for (k, x) in page.iter().map(|p| ("page", p.as_str())).chain(more) {
        // The dash is a fixed word of ours; everything a person typed has to be a plain word or sentence.
        if x != "-" && !word_ok(x) {
            return Err(match k {
                "title" => "give the page a title",
                "as" | "name" => "a name is missing",
                "site" => "give the site a name",
                _ => "a value is empty or has characters that are not allowed",
            }
            .into());
        }
        v.push(format!("--{k}={x}"));
    }
    v.push(format!("--home={home}"));
    Ok((v, input))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn act(v: serde_json::Value) -> Result<(Vec<String>, String), String> {
        let a: Action = serde_json::from_value(v).map_err(|e| e.to_string())?;
        let (args, input) = call(&a, Path::new("/h"))?;
        Ok((args, String::from_utf8(input).unwrap()))
    }

    #[test]
    fn every_action_is_a_fixed_list_and_secrets_stay_out_of_it() {
        let (v, i) = act(
            json!({"do": "new", "kind": "page", "title": "My plan", "name": "Ann", "text": "# x"}),
        )
        .unwrap();
        assert_eq!(
            v,
            [
                "page",
                "new",
                "--title=My plan",
                "--as=Ann",
                "--file=-",
                "--home=/h"
            ]
        );
        assert_eq!(i, "# x");
        let (v, i) = act(json!({"do": "join", "code": "nexus-page1.secret"})).unwrap();
        assert_eq!(v, ["page", "join", "--home=/h"]);
        assert_eq!(i, "nexus-page1.secret");
        let (v, i) = act(json!({"do": "edit", "page": "s1", "edits": [
            {"do": "set", "id": "a", "rev": "r", "block": {"kind": "p", "text": "private"}},
            {"do": "add", "after": "", "block": {"kind": "todo", "text": "", "done": true}},
            {"do": "remove", "id": "a", "rev": "r"}, {"do": "move", "id": "a", "after": "b"}, {"do": "title", "title": "T"}]}))
        .unwrap();
        assert_eq!(v, ["page", "edit", "--page=s1", "--home=/h"]);
        assert!(i.starts_with(r#"[{"do":"set","id":"a","rev":"r","block":{"kind":"p","text":"private","indent":0,"done":false}},{"do":"add","after":"","#), "{i}");
        let (v, _) =
            act(json!({"do": "invite", "page": "s1", "name": "Bob", "editor": false})).unwrap();
        assert_eq!(
            v,
            [
                "page",
                "invite",
                "--page=s1",
                "--name=Bob",
                "--role=reader",
                "--home=/h"
            ]
        );
        let (v, _) = act(json!({"do": "leave", "page": "s1", "force": true})).unwrap();
        assert_eq!(
            v,
            ["page", "leave", "--page=s1", "--force=true", "--home=/h"]
        );
    }

    #[test]
    fn tables_canvases_and_forms() {
        let new = |kind: &str, text: &str| {
            act(json!({"do": "new", "kind": kind, "title": "T", "name": "Ann", "text": text}))
                .unwrap()
        };
        assert_eq!(
            new("table", "a,b\n").0[3..],
            ["--as=Ann", "--kind=table", "--file=-", "--home=/h"]
        );
        assert_eq!(
            new("table", " ").0[3..],
            ["--as=Ann", "--kind=table", "--home=/h"]
        );
        assert_eq!(
            new("canvas", "").0[3..],
            ["--as=Ann", "--kind=canvas", "--home=/h"]
        );
        let (_, i) = act(json!({"do": "edit", "page": "s", "edits": [
            {"do": "add", "after": "", "is": "row", "fields": {"a": "1"}}, {"do": "set", "id": "r", "fields": {"a": ""}},
            {"do": "remove", "id": "r"}]}))
        .unwrap();
        assert_eq!(
            i,
            r#"[{"do":"add","after":"","is":"row","fields":{"a":"1"}},{"do":"set","id":"r","rev":"","fields":{"a":""}},{"do":"remove","id":"r","rev":""}]"#
        );
        // The code of a form goes the same way as the answers: over standard input.
        let (v, i) =
            act(json!({"do": "fill", "code": "nexus-form1.x", "cells": {"a": "me"}})).unwrap();
        assert_eq!(v, ["page", "fill", "--home=/h"]);
        assert_eq!(i, r#"{"cells":{"a":"me"},"code":"nexus-form1.x"}"#);
        assert_eq!(
            act(json!({"do": "fill", "code": "c"})).unwrap().1,
            r#"{"code":"c"}"#
        );
    }

    #[test]
    fn a_canvas_picture_is_a_new_png_file_only() {
        let dir = std::env::temp_dir().join(format!("nexus-png-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let folder = dir.to_str().unwrap();
        // The eight bytes that start every PNG file, as base64.
        let png = "iVBORw0KGgo=";
        let written = write_png(folder, "../My Plan", png).unwrap();
        assert!(written.ends_with("nexus-my-plan.png"));
        assert!(write_png(folder, "../My Plan", png)
            .unwrap_err()
            .contains("already there"));
        assert!(write_png(folder, "x", "PHN2Zz4=").is_err(), "not a PNG");
        assert!(write_png(folder, "x", "no base64!").is_err());
        assert!(write_png("relative", "x", png).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_export_is_one_plain_file_name() {
        for (title, want) in [
            ("My guests", "nexus-my-guests.csv"),
            ("../../etc/passwd", "nexus-etc-passwd.csv"),
            ("C:\\con", "nexus-c-con.csv"),
            ("...", "nexus.csv"),
            ("Übersicht 2027", "nexus-übersicht-2027.csv"),
        ] {
            assert_eq!(file_name(title, Format::Csv), want);
        }
        assert!(file_name(&"a".repeat(500), Format::Svg).len() < 80);
        #[cfg(unix)]
        {
            let (v, _) = act(json!({"do": "save", "page": "s", "folder": "/tmp", "title": "T", "format": "svg", "part": "f1"})).unwrap();
            assert_eq!(v[3..], ["--out=/tmp/nexus-t.svg", "--part=f1", "--home=/h"]);
        }
    }

    #[test]
    fn hostile_actions_are_refused() {
        for v in [
            json!({"do": "serve"}),
            json!({"do": "list", "home": "/x"}),
            json!({"do": "show", "page": ""}),
            json!({"do": "show", "page": "--home=/x"}),
            json!({"do": "show", "page": "a\nb"}),
            json!({"do": "edit", "page": "s", "edits": [{"do": "title", "title": "x", "id": "y"}]}),
            json!({"do": "edit", "page": "s", "edits": [{"do": "set", "id": "a", "rev": "", "block": {"kind": "p", "text": "", "html": "x"}}]}),
            json!({"do": "new", "kind": "page", "title": "", "name": "Ann", "text": ""}),
            json!({"do": "join", "code": "x".repeat(MAX_INPUT + 1)}),
            json!({"do": "new", "kind": "film", "title": "x", "name": "Ann", "text": ""}),
            json!({"do": "save", "page": "s", "folder": "docs", "title": "x", "format": "csv", "part": ""}),
            json!({"do": "save", "page": "s", "folder": "/tmp", "title": "x", "format": "exe", "part": ""}),
            json!({"do": "save", "page": "s", "folder": "/tmp", "title": "x", "format": "csv", "part": "--home=/x"}),
            json!({"do": "form", "page": "s", "form": ""}),
            json!({"do": "fill", "code": "x", "cells": {"a": 1}}),
        ] {
            assert!(
                act(v.clone()).is_err(),
                "{:.80} was accepted",
                v.to_string()
            );
        }
    }
}
