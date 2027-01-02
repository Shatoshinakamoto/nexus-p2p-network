#!/usr/bin/env python3
# Asks both rules, Go (embodiedpack/irreversible.go) and Rust (nexus-database, body_pack.rs), about the same random targets.
# Both are built from the two checkouts. Usage: irr_same_answers.py <P2P-AI> <nexus-database> <work folder>
import os, random, re, subprocess, sys
P2P, NXDB, W = sys.argv[1:4]
N, SEED = 400_000, 20261222
rust = open(os.path.join(NXDB, "crates/nxdb/src/body_pack.rs"), encoding="utf-8").read()
def item(start, end="\n}\n"):  # one item of the Rust file, from its first line to its end
    i = rust.index(start); return rust[i:rust.index(end, i) + len(end)]
main_rs = item("pub const IRREVERSIBLE_WORDS", "\n];\n") + item("pub(crate) fn last_element") + item("pub fn target_irreversible") + """
use std::io::{BufRead, Write};
fn main() {
    let out = std::io::stdout(); let mut out = std::io::BufWriter::new(out.lock());
    for l in std::io::stdin().lock().lines() { // one target per line, its UTF-8 in hex
        let l = l.unwrap();
        let b: Vec<u8> = (0..l.len() / 2).map(|i| u8::from_str_radix(&l[2 * i..2 * i + 2], 16).unwrap()).collect();
        writeln!(out, "{}", target_irreversible(&String::from_utf8(b).unwrap()) as u8).unwrap();
    }
}
"""
os.makedirs(W + "/rs"); os.makedirs(W + "/go")
open(W + "/rs/main.rs", "w", encoding="utf-8").write(main_rs)
subprocess.run(["rustc", "--edition", "2021", "-O", "-A", "warnings", "-o", W + "/rs/rule", W + "/rs/main.rs"], check=True)
go = open(os.path.join(P2P, "P2P-AI-Nodes/Go/embodiedpack/irreversible.go"), encoding="utf-8").read()
open(W + "/go/rule.go", "w", encoding="utf-8").write(go.replace("package embodiedpack", "package main", 1))
open(W + "/go/main.go", "w").write("""package main
import ("bufio"; "encoding/hex"; "fmt"; "os")
func main() {
	in, out := bufio.NewScanner(os.Stdin), bufio.NewWriter(os.Stdout); in.Buffer(nil, 1<<20); defer out.Flush()
	for in.Scan() { b, err := hex.DecodeString(in.Text()); if err != nil { panic(err) }; if targetIrreversible(string(b)) { fmt.Fprintln(out, 1) } else { fmt.Fprintln(out, 0) } }
}
""")
open(W + "/go/go.mod", "w").write("module rule\ngo 1.27\n")
subprocess.run(["go", "build", "-o", W + "/go/rule", "."], cwd=W + "/go", check=True)
rnd = random.Random(SEED)
words = re.findall(r'"([^"]+)"', main_rs[:main_rs.index("];")])
plain = ["Save", "draft", "Close", "Sender", "Postcode", "File", "later", "10", "30", "4.99", "x", "é", "Ü", "İ", "K", "ß", "Σ", "ſ", "日本", "🙂"]
seps = ["/", "/", ":", ":", " ", " ", "-", "_", ".", "//", ": ", " / ", "\t", "\u00a0", "\u0085", "\u2003", "\u3000", "\u200b", ""]
roles = ["button", "window", "pane", "list_item", "menu-item", "tab", "text", "bütton", "b1", ""]
def piece(): # one in twelve is a word of the list, so both answers come up often
    if rnd.random() < 1 / 12: w = rnd.choice(words); return w if rnd.random() < 0.5 else w.title()
    return rnd.choice(plain)
def target():
    t = ""
    for _ in range(rnd.randint(1, 4)):
        if rnd.random() < 0.7: t += rnd.choice(roles) + ":"
        for _ in range(rnd.randint(0, 5)): t += piece() + rnd.choice(seps)
        t += rnd.choice(["/", "/", "", ":"])
    if rnd.random() < 0.05: t += " ".join(piece() for _ in range(40))
    return t
data = "\n".join(target().encode().hex() for _ in range(N)) + "\n"
a, b = (subprocess.run([W + p], input=data, capture_output=True, text=True, check=True).stdout.split() for p in ("/go/rule", "/rs/rule"))
if len(a) != N or len(b) != N: sys.exit("not every target got an answer")
differ = sum(x != y for x, y in zip(a, b))
print(f"{N} random targets (seed {SEED}), {a.count('1')} of them irreversible: same answer for {N - differ}, different for {differ}")
sys.exit(bool(differ) or not 0.2 < a.count("1") / N < 0.8)
