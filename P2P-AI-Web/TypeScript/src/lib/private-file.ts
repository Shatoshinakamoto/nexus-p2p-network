// private-file.ts -- keeps the web app's SQLite database readable by its owner only (used by db.ts).
//
// Why: SQLite creates files with the umask of the shell that started the app. With the usual umask 022 the database,
// which holds chats, e-mail addresses, password hashes and sealed secrets, was readable by every user of the computer.
//
// Inputs: DB_PATH, set by the operator. Trust boundary: other local users of the same machine.
// Security: CWE-732, CWE-276, NIST AC-3 and SC-28, OWASP ASVS V14. On Windows the mode bits do nothing: there the
// folder's access list decides, and a user profile folder is private by default.
// Dependencies: node:fs and node:path only.
import { closeSync, constants, existsSync, fchmodSync, mkdirSync, openSync } from "node:fs";
import { dirname } from "node:path";

/** Files SQLite puts next to the database; they hold parts of its content. */
const SIDE_FILES = ["-wal", "-shm", "-journal"];

/**
 * Creates the database file with mode 0600, or sets that mode on the files an older version left readable, before
 * SQLite opens them. Files that SQLite creates later (-wal, -shm) take the mode of the database file.
 *
 * A folder that does not exist yet is created with mode 0700. The mode of an existing folder is not changed, because
 * it may be shared on purpose (a mounted volume).
 *
 * @param path database file; the caller handles ":memory:".
 * @param warn receives one line when the mode of an existing file cannot be changed (another owner, or a file system
 *   without modes). The app still starts then: it could read the file before as well.
 * @throws when the folder or a new database file cannot be created.
 */
export function makeDatabasePrivate(path: string, warn: (msg: string) => void = console.warn): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  // SECURITY: created with 0600 in one step, so there is no moment in which others can open it (CWE-377).
  for (const file of [path, ...SIDE_FILES.map((s) => path + s).filter((f) => existsSync(f))]) {
    let fd: number;
    try {
      fd = openSync(file, constants.O_RDWR | (file === path ? constants.O_CREAT : 0), 0o600);
    } catch (e) {
      if (file !== path && (e as NodeJS.ErrnoException).code === "ENOENT") continue; // SQLite removed it meanwhile
      throw e;
    }
    try {
      // SECURITY: on the open file, not on its name, so the name cannot be swapped in between (CWE-367).
      fchmodSync(fd, 0o600);
    } catch {
      warn("web database: the file mode could not be set to owner only (0600); other users of this computer may be able to read it");
    } finally {
      closeSync(fd);
    }
  }
}
