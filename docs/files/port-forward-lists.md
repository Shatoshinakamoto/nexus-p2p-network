# The two allow-lists of port forwarding (SHP-N15)

Port forwarding ([features/reach-port-forward.md](../features/reach-port-forward.md)) is controlled by two lists on
the **serving** machine. Both are empty by default, and with either one empty nothing can be forwarded.

## 1. The port list: `--port-forward-ports`

* **What it is:** the loopback ports of this machine that listed devices may forward to themselves.
* **Where it lives:** a flag of `p2preach serve`, not a file. `p2preach serve` reads it once at start.
* **Format:** 1 to 16 port numbers, separated by commas or spaces, for example `3000,5173`. Numbers only: a host, a
  name, a range, a leading zero or a duplicate stops the start.
* **Entries:** the project ships none. Each number is your own choice; write down in your own notes why a port is
  listed, who asked for it and when, the same way you would for a firewall rule.
* **Changing it:** stop the agent, change the flag, start it. The person who runs the agent decides.
* **Risk when too wide:** every listed port is reachable by every listed device, whatever program listens there.
  Never list the port of a database, an admin interface, a metadata or control service, or the agent's own ports. If
  a dev server stops and another program takes its port, that program is reachable (CWE-918, NIST CM-7).

## 2. The key list: `--port-forward-keys FILE`

* **What it is:** the public keys of the devices that may open forwards.
* **Where it lives:** any path the agent's user can read. `p2preach serve` reads it at start and on every SIGHUP.
  When the flag is not given, the dial allow-list (`--dial-allow` or `--dial-allow-fleet`) is used instead.
* **Format:** the same as the dial allow-list file: one canonical base64 Ed25519 public key per line, `#` starts a
  comment, at most 64 keys, at most 64 KiB. Any other line is an error.
  ```
  # devices that may open forwards
  <base64 public key of the laptop>     # laptop, added 2026-12-22, asked by the owner
  ```
* **Entries:** the project ships none. Put the reason, who asked and the date in the comment of each line, as above.
  A device's key comes from `p2preach keygen --public-key --out FILE` on that device (line 3 of the output).
* **Changing it:** edit the file, then `kill -HUP <pid>`. A removed key loses its open forwards at once. A file that
  does not parse leaves the old list in place and is logged as `p2preach port-forward-keys kind=reload outcome=failed`.
  The owner of the serving machine approves changes.
* **Secrecy:** the file holds public keys only, so it need not be secret. It must not be writable by others: whoever
  can write it can give a device access.
* **Risk when too wide:** a listed device can reach every listed port. List only devices you own; remove a lost
  device at once (CWE-284, NIST AC-2).

## 3. The admin socket: `--port-forward-admin PATH`

* **What it is:** a Unix socket through which `p2preach forwards list|close` talk to the running agent.
* **Where it lives:** a path of your choice inside a directory that only the agent's user can enter (`chmod 700`).
  The agent creates it with mode 0600 and removes it when it stops.
* **Format:** one request line (`LIST` or `CLOSE <32 hex id>`), one JSON line back. See
  [commands/p2preach.md](../commands/p2preach.md#port-forwarding-forward-forwards-and-serve---port-forward--shp-n15-2026-12-22).
* **Risk:** whoever can open the socket can see who has forwards open and close them. The agent refuses a directory
  that group or others can enter (POSIX). On Windows keep it in your user profile (not tested there yet).
