/**
 * host.ts -- the one door between the pages and the program that hosts them (PRC-F-16a, the shared page package).
 *
 * Purpose: the pages used to call Tauri directly, so no other program could show them. They now call `ipc.ts`, and
 * `ipc.ts` calls the host set here. The desktop app sets the Tauri host (host-tauri.ts); another program that shows
 * the page package (pages-package.tsx) sets its own.
 * Inputs / outputs: a command name and arguments from ipc.ts go to the host; the host's answer comes back unchanged.
 * Trust boundary: the page and its host. The host is the authority: it must check every command name and argument
 * against its own allow-list before it runs anything (CWE-20, CWE-284, ASVS V5.1), as src-tauri/src/main.rs does.
 * Security: the host is set once; a second set is refused, so a script that runs later in the same page cannot put
 * itself between the pages and the host through this module (CWE-913). Nothing here keeps or logs arguments (CWE-532).
 * Dependencies: none.
 */

/** What a program must offer to show the pages. */
export interface HostBridge {
  /**
   * Runs one command and resolves with its value, or rejects with a text that is safe to show (no secrets).
   * @param cmd one of the command names in ipc.ts
   * @param args the command's named arguments
   * @param onLine set for the commands that stream output (compose, follow_logs, run_setup): gets each line
   */
  call(cmd: string, args: Record<string, unknown>, onLine?: (line: string) => void): Promise<unknown>;
}

let host: HostBridge | null = null;

/** Sets the host, once, before the pages are mounted. Throws when one is set already or has no `call`. */
export function setHost(h: HostBridge): void {
  if (host) throw new Error("the page host is already set"); // SECURITY: never replaced later (CWE-913)
  if (typeof h?.call !== "function") throw new Error("a page host needs a call function");
  host = h;
}

/** Runs a command on the host; rejects when no host is set (fails closed, no fallback). */
export function hostCall(cmd: string, args: Record<string, unknown>, onLine?: (line: string) => void): Promise<unknown> {
  if (!host) return Promise.reject(new Error("no page host is set"));
  return host.call(cmd, args, onLine);
}
