// Tests for src/lib/private-file.ts: the SQLite database and its side files are owner-only whatever the umask is,
// also when an older version left them readable (CWE-732).
import { chmodSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { makeDatabasePrivate } from "@/lib/private-file";

const mode = (p: string) => statSync(p).mode & 0o777;

// Windows has no mode bits; there the folder's access list decides.
describe.skipIf(process.platform === "win32")("makeDatabasePrivate", () => {
  let dir = "";
  beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "p2pdb-")); });
  afterEach(() => { rmSync(dir, { recursive: true, force: true }); });

  it("creates the folder and the database owner-only, and SQLite's side files follow", () => {
    const path = join(dir, "data", "p2p.sqlite");
    makeDatabasePrivate(path);
    const db = new DatabaseSync(path);
    db.exec("PRAGMA journal_mode = WAL; CREATE TABLE t (x); INSERT INTO t VALUES (1);");
    expect(mode(join(dir, "data"))).toBe(0o700);
    for (const f of [path, `${path}-wal`, `${path}-shm`]) expect(mode(f)).toBe(0o600);
    db.close();
  });

  it("closes files an older version left readable and keeps their content", () => {
    const path = join(dir, "p2p.sqlite");
    const old = new DatabaseSync(path);
    old.exec("CREATE TABLE t (x); INSERT INTO t VALUES (42);");
    old.close();
    writeFileSync(`${path}-journal`, "");
    chmodSync(path, 0o644);
    chmodSync(`${path}-journal`, 0o644);
    chmodSync(dir, 0o755);
    makeDatabasePrivate(path);
    expect(mode(path)).toBe(0o600);
    expect(mode(`${path}-journal`)).toBe(0o600);
    expect(mode(dir)).toBe(0o755); // an existing folder may be shared on purpose
    const db = new DatabaseSync(path);
    expect(db.prepare("SELECT x FROM t").get()).toMatchObject({ x: 42 });
    db.close();
  });
});
