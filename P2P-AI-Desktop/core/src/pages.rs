//! pages -- the desktop app's "Shared pages": the closed list of what the page can ask of `p2phost page`
//! (docs/features/shared-pages.md; plan row DSV-30).
//!
//! Purpose: turn one action of the view into the fixed argument list of the program and what it reads on standard input.
//!
//! Inputs and trust boundaries: actions from the webview (titles, texts, invite codes that a person pasted). `p2phost` checks
//! every value again. Output: arguments and input for one short run; the Tauri shell starts it.
//!
//! Security controls:
//!   * A closed enum and closed structs: unknown names are refused (CWE-20, CWE-915).
//!   * Values go as one `--name=value` argument, so none can become an option (CWE-88); no shell (CWE-78).
//!   * An invite code is a secret and text is private: both go over standard input, never into the argument list, which other
//!     programs on the computer can read (CWE-214).
//!
//! Dependencies: serde, serde_json (already in the crate).

use serde::{Deserialize, Serialize};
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

/// One change of a page; the names are those of `p2phost page edit`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum Edit {
    Title {
        title: String,
    },
    Add {
        after: String,
        block: Block,
    },
    Set {
        id: String,
        rev: String,
        block: Block,
    },
    Move {
        id: String,
        after: String,
    },
    Remove {
        id: String,
        rev: String,
    },
}

/// What the page can ask for. Everything else is refused by serde.
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    List {},
    /// Starts a page; `markdown` may be empty.
    New {
        title: String,
        name: String,
        markdown: String,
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
    /// Returns the page as Markdown.
    Export {
        page: String,
    },
    /// Makes a release of a site that shows the page. Nothing is sent.
    Publish {
        page: String,
        site: String,
    },
    Leave {
        page: String,
        force: bool,
    },
}

/// The arguments of `a` and what goes to the program's standard input.
///
/// Errors: a plain sentence for the person.
pub fn call(a: &Action, home: &Path) -> Result<(Vec<String>, Vec<u8>), String> {
    let home = home
        .to_str()
        .ok_or("the settings folder's name is not plain text")?;
    let mut input = Vec::new();
    let (verb, page, more): (&str, Option<&String>, Vec<(&str, &str)>) = match a {
        Action::List {} => ("list", None, vec![]),
        Action::New {
            title,
            name,
            markdown,
        } => {
            input = markdown.clone().into_bytes();
            (
                "new",
                None,
                vec![("title", title), ("as", name), ("file", "-")],
            )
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
        Action::Publish { page, site } => ("publish", Some(page), vec![("site", site)]),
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
        let (v, i) =
            act(json!({"do": "new", "title": "My plan", "name": "Ann", "markdown": "# x"}))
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
    fn hostile_actions_are_refused() {
        for v in [
            json!({"do": "serve"}),
            json!({"do": "list", "home": "/x"}),
            json!({"do": "show", "page": ""}),
            json!({"do": "show", "page": "--home=/x"}),
            json!({"do": "show", "page": "a\nb"}),
            json!({"do": "edit", "page": "s", "edits": [{"do": "title", "title": "x", "id": "y"}]}),
            json!({"do": "edit", "page": "s", "edits": [{"do": "set", "id": "a", "rev": "", "block": {"kind": "p", "text": "", "html": "x"}}]}),
            json!({"do": "new", "title": "", "name": "Ann", "markdown": ""}),
            json!({"do": "join", "code": "x".repeat(MAX_INPUT + 1)}),
        ] {
            assert!(
                act(v.clone()).is_err(),
                "{:.80} was accepted",
                v.to_string()
            );
        }
    }
}
