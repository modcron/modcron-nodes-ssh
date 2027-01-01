# modcron-nodes-ssh

A Modcron plugin with SSH nodes: **SSH Command** runs a command on an SSH server, and **SFTP** reads, writes, lists, deletes, renames and makes files and folders there. Both sign in through an **SSH server** service, and nodes with the same service settings share one SSH connection.

Package `com.modcron.nodes.ssh`, artifact `com.modcron:modcron-nodes-ssh`, plugin id `modcron-nodes-ssh`. It uses [Apache MINA SSHD](https://mina.apache.org/sshd-project/) 2.21.0, shaded into the jar and relocated under `com.modcron.ssh.shaded`, so a server or another plugin with its own copy never meets it. **Which version for which server:** 0.1.x is for Modcron 0.3.0-rc1 (Node API 0.4); 0.2.x needs Node API 0.6 (the server's encrypted secrets file for the generated key, and the server's accept for SFTP In and SSH In) and does not load on 0.3.0-rc1; 0.3.x needs Node API 0.9 (SSH In's reply connector, held by the engine).

**Status: beta.** The plugin has been tried against a real OpenSSH 10 server (a command, an SFTP round trip, a generated key accepted by the server, a host key remembered and a changed one refused). **Not tried:** other SSH servers, RSA and ECDSA keys, a security key's hardware (its signatures are tested with stand-ins), arm64. Its tests run against an SSH server of their own, started on this machine. It is young: expect rough edges, and tell us what you find.

Words used here are in [GLOSSARY.md](GLOSSARY.md).

## Node types

All node types are in the palette group SSH (category `ssh`), triggers included.

| Node type | Id | What it does |
|---|---|---|
| SSH Command | `ssh-command` | Runs a command and puts `{exitCode, stdout, stderr, stdoutCut, stderrCut, durationMs}` at *Result path* (`payload` by default) |
| SFTP | `sftp` | One *Operation* per message: `read`, `write`, `list`, `delete`, `rename`, `mkdir` |
| SFTP In | `sftp-in` | Trigger (0.2): listens for SFTP uploads; each file a client writes and closes starts a flow, the file attached |
| SSH In | `ssh-in` | Trigger (0.2): listens for SSH commands; `ssh -p <port> user@host '<command>'` starts a flow, and the message wired back to its reply connector (0.3) answers it: standard output, standard error, exit code. In Interactive mode (0.6) `ssh -p <port> user@host` opens a session: each line typed starts a flow, and its answer is printed before the next prompt |

Failures go to the node's error output, in words. A test run (simulate) connects to nothing: it says what would run or move (the server, the command, the path, the mode and the size), so both node types are safe to simulate.

### SSH Command

- *Command* is the text you would type after `ssh user@host`; it runs in the account's login shell. It may hold `{{path}}` templates such as `{{payload.command}}`. Then the message decides what runs, and if a trigger before it takes messages from outside the server (a webhook, MQTT, a chat), the draft check warns: "A message decides what runs on the SSH server of service '…'".
- *Standard input* (optional) is a path in the message; its text is given to the command, which then reads end of input. Without it the command reads end of input at once.
- *Time limit* (60 s by default, at most an hour): when it passes, the SSH channel is closed and the message goes to the error output. The command may still be running on the server.
- *Output cap*: standard output and standard error are each kept up to 1 MB by default (at most 16 MB), as text in the *Encoding* (UTF-8). Past the cap the text is cut and `stdoutCut` or `stderrCut` is true; the command is not stopped, because refusing would lose the result of a command that has already run. The node reserves the working memory for both caps before it sends the command, so a server short of memory refuses the message before anything runs.
- A non-zero exit is an ordinary result, unless *Non-zero exit is an error* is on: then the message, with its result, goes to the error output with the exit code and the last lines of standard error.
- **A command is never sent twice.** Once it may have reached the server, nothing is tried again, whatever happens (as for an HTTP POST). Only when the SSH connection is found broken before the command was sent is the connection made again, once, and the command sent there.

### SFTP

- *Path* (and *To* for rename) may hold `{{path}}` templates, with the same draft check warning as *Command*. A relative path starts in the account's home folder. A value from the message may choose a name there, not another place: one that brings a `..` into the path, or that, after other text, starts the path again from another place (a drive such as `C:/`, or `//host`), is refused and the message goes to the error output. One leading slash is fine: `/backup/{{payload.path}}` stays in `/backup`. A setting that begins with the value (`{{payload.path}}`) lets the message name any place; the draft check warns if a trigger before the node takes messages from outside the server. A `..` typed in the setting itself works, and `{{vars.…}}` and `{{secrets.…}}` are not checked.
- **read**: the size is checked first, then the file is read into an attachment (*Attachment* names it; empty: the file's own name). Files over the *Size limit* (16 MB by default, at most 256 MB) are refused before anything is read. The node reserves working memory for the file first. The result is `{path, size, modified, attachment}`.
- **write**: the text at *Content* (`payload` by default; anything but text is written as its JSON text), or the attachment named in *Attachment*. *Mode*:
  - `replace` (default) writes to a hidden temporary name beside the file and renames it into place with OpenSSH's `posix-rename`, so a failed write leaves the old file as it was and removes the temporary file. On a server without `posix-rename` (and SFTP before version 5) the old file is removed just before the rename;
  - `create-new` refuses a file that exists;
  - `append` adds to the end; a failed append may leave part of it written.
- **list**: `[{name, size, modified, kind}]` (`kind` is `file`, `folder`, `link` or `other`), at most 10,000 entries (a larger folder is refused in words). *Pattern* is an optional glob on the name, such as `*.csv`.
- **delete** removes a file or an empty folder; **rename** refuses a *To* that exists; a missing *Path* is an error unless *Missing is fine* (then `deleted` or `renamed` is false). **mkdir** makes one folder; with *Parents* it makes the folders on the way and a folder that is there already is fine (as `mkdir -p`).
- *Time limit* (120 s by default): when it passes, the SFTP channel is closed and the message goes to the error output.

## Modcron as an SSH server (0.2)

SFTP In and SSH In make Modcron listen for SSH clients, such as a scanner that uploads what it scans, or a build that runs `ssh -p 2222 builder@modcron 'deploy web'`. Both are triggers: what a client sends starts a flow. Their messages carry what someone outside the server sent: they are marked so, and a node that would run or touch something a message names warns in the draft check.

**What they share:**

- *Socket*: where the node listens: one of the server's TCP sockets, or a port of its own such as `2222/tcp` where the server allows any port (`modcron.sockets.allow-any-port`). One node per socket. The server binds, accepts, limits and charges the connections, and hands each to the node: the plugin opens no port of its own. (Needs Node API 0.6.)
- **Modcron's host key**: one per node (so each port is its own server to clients, which remember keys per host and port anyway), an Ed25519 key made the first time the node starts and kept in the node's own secrets (the server's encrypted secrets file), so clients see the same key across restarts and deploys. The node log says its fingerprint at every start, so clients can pin it. **In Operate, right-click the node › Rotate host key** (`rotate-host-key`) makes a new one, used from the next connection; clients that remembered the old one refuse the new one until they forget it.
- **Sign-in**: *Allowed public keys*, one per line as in an `authorized_keys` file: `ssh-ed25519`, ECDSA and RSA keys, and security keys (FIDO, made with `ssh-keygen -t ed25519-sk` or `-t ecdsa-sk`: `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`). A line of another type (such as `ssh-dss`) is refused by the draft check, which names its type. A security key must be touched at each sign-in, unless `no-touch-required` is before the key in its line; `verify-required` there also asks for its PIN or fingerprint. Other options before a key are ignored. With no keys listed, every key is refused. *Also allow a password* (off by default) adds one *User name* and *Password* (the name of a secret), for devices that cannot use a key (cameras, scanners and printers often cannot). An optional *User name* must match when set. The password's secret is read at each sign-in: a changed password counts from the next sign-in, with no reset or deploy, and while the secret is missing or empty every password is refused. Connections that are already open stay open; to close them at once, reset the node. After a wrong password, the client's address must wait before it may try again: 1 s, doubling with each wrong one in a row up to 30 s; a sign-in that works starts it again (keys have no wait: they cannot be guessed, and clients offer several in turn). Refused sign-ins are written to the node log, at most a line every 10 s per address with a count: the address and the user name, or the key's fingerprint, never a password; for a security key, also why (not touched, or its PIN or fingerprint not checked where the line says `verify-required`).
- **Limits**: *Most sessions* (4 by default, at most 64) clients at once: the server turns one more away and counts it; 30 s to sign in; a session idle for 5 minutes is closed. The server charges each connection 192 KB of its connections share: a session's own buffers (measured about 80 KB) and a 64 KB channel window, the most a client may send ahead before the node takes it. The node declares its SSH server and its sessions' threads (one per SFTP session).
- **What clients send is counted before it is held**: an upload or a command's input is held in the server's working memory in steps of 64 KB, each reserved before it is held, and the one copy made for the message too. When the server has no room the client is refused in words and the server goes on; clients sending at once take turns (the one holding most waits up to 20 s, the others are refused at once and give their room back). While a large upload waits its turn, the server's working-memory refusal count rises (about one per second of waiting, as the upload asks again): that is the wait, not a fault.
- **Nothing else is offered**: no port forwarding, no agent, no X11. SFTP In offers SFTP only; SSH In takes commands (`exec`), and in Interactive mode also sessions (a shell request), and nothing runs on the server: the flow decides what a command or a line means.
- **A test run** (simulate) opens no listener.

### SFTP In

- A client uploads into a folder that holds no files: it may write and close files, make folders (empty ones, kept until the node stops, at most 1,000), list them (they list empty) and rename (nothing to do: the file started its flow already). Reading and deleting are refused in words. `sftp` and WinSCP work.
- Each file **completely written and closed** starts a flow: payload `{path, name, size, user, keyFingerprint}` (`keyFingerprint` null for a password sign-in), the file attached under its name. A file whose session ends before the client closed it starts no flow.
- *Largest file*: 16 MB by default, at most 256. A larger file is refused to the client as it passes the limit: "file too large: 16 MB at most". The file is held in the server's working memory until the flow has it: the file and its one copy for the message, so a server holds a file of up to about its working memory when it is the only upload, and about half of it while other uploads are held (16 MB and 8 MB on a 128 MB server, whose working memory is 16 MB). The node log says so at start when *Largest file* is past that. Without room: "busy, try again shortly: the server is short of working memory for this file now", or, for a file past what the server can hold, "too large for this server now: its working memory (16 MB) holds a file of up to about 16 MB when it is the only upload, about 8 MB while others are held; try again when it is quieter, or send a smaller file".
- **When the flow cannot take the file** (its inboxes are full), the client's close is refused, "busy, try again": the client knows the file did not arrive.
- **Every refused upload is also said in the node log** (at most one line every 10 s; refusals in between are counted and said when the 10 s end): many clients, OpenSSH's `sftp` among them, show only "Failure", not the words.

### SSH In

- `ssh -p <port> user@host '<command>'` starts a flow: payload `{command, user, keyFingerprint, stdin}`. *stdin* is what the client sent, up to *Largest input* (1 MB by default); a client that sends nothing within a second sends none (so `ssh` without `-n` does not hang). Past the limit: "input too large".
- **The answer:** wire the flow's answer back to SSH In's **reply connector** (any node may connect to it). That message gives the client its standard output and standard error (the *Answer* settings: paths, `payload.stdout` and `payload.stderr` by default; text as it is, anything else as its JSON text) and its exit code (*Answer: exit code*, 0, or a number at *Answer: exit code path*). Then the client's command ends with that code. Only the first answer counts.
- An answer that cannot be made (an exit code that is not a number from 0 to 255) ends the command with exit code 1 and "The flow could not make its answer: its exit code or output could not be read."; the message leaves by the error output with the reason.
- *Deadline* on SSH In (60 s): without an answer by then, the client gets exit code 124 and "No answer from the flow in time". Nothing wired back to the reply connector means every client gets that; the draft check warns.
- The engine holds each waiting client (not the node): a client that leaves is let go at once, and an answer that comes after it left, or after the deadline, writes nothing. The output **done** gives one message per finished command; its status is the exit code sent.
- When the flow cannot take the command: exit code 75, "busy, try again". When the server has no working memory for the input: exit code 75, "busy, try again shortly: the server is short of working memory for this input now". The answer's bytes are counted in the server's working memory before they are made, and held until the client has them; without room: exit code 75, "busy, try again shortly: the server is short of working memory for this answer now", and the message leaves by the error output. When the flow can no longer answer (the node was removed, the server is stopping): exit code 75, "The flow can no longer answer this command. Try again in a moment."

### SSH In: Interactive mode (0.6)

For a chat from a terminal, such as talking to an Agent: set *Mode* to `interactive`. Commands keep working as in `commands` mode (the default; a node saved before 0.6 has no *Mode* and stays in `commands` mode, where `ssh` without a command gets one line, "This SSH In runs commands: give one, as in ssh -p <port> host 'your command'. Interactive mode (a prompt) is a setting of this node: set Mode to interactive.", and exit code 2; no flow starts).

- `ssh -p <port> user@host` (with or without a terminal) opens a session: the optional *Greeting*, then the *Prompt* (`> `). **Each line you type is one message**: payload `{line, session, first, user, keyFingerprint}`. `session` is an id that stays the same for the whole session, for flows that keep something for each session by it; `first` is true for the session's first line.
- **The answer** comes through the reply connector with the same *Answer* settings as a command's, is printed whole (standard output, then standard error), then the prompt. The exit code is ignored in a session: a non-zero one prints standard error and the session stays open.
- *Answer: close when* (a path, `payload.close` by default): when its value is true, the answer is printed and the session ends with the answer's exit code. So a flow can close on "bye", on an error, or when the Agent decides.
- **One line at a time.** What is typed while a line waits for its answer is kept (up to 64 KB) and taken once the answer is printed. With a terminal more is left out, in words; without one, reading waits for the answer, so piped input of any length is taken whole. Without an answer by the *Deadline*: "No answer from the flow in time", then the prompt; the session stays open.
- **With a terminal** the node does the line handling: echo, backspace, Ctrl-C (drops the line being typed, or stops waiting for the current answer and shows the prompt; that answer is not printed when it comes), and Ctrl-D or `exit` on an empty line to close. Arrow keys and other escape sequences are left out. **Without a terminal** (`echo hi | ssh -p 2222 you@modcron`): plain lines from standard input, answers to standard output, no greeting or prompt; the end of the input ends the session once the last line is answered.
- **A line is at most 64 KB**: a longer one is not sent, and the person is told "That line is too long: 64 KB at most. It was not sent."
- *Idle limit* (15 minutes, 1 to 1440): a session with no input for that long is closed in words; never while a line waits for its answer. A session whose client stops reading an answer is closed after a few minutes.
- **The output done** gives one message per finished line (as for a command) and one when a session ends: `{session, user, lines, reason}`, where `lines` is how many lines it sent and `reason` is `ended` (Ctrl-D, `exit`, or the end of the input), `left` (the client went away), `idle`, `flow` (*Answer: close when*), or `closed` (the action below). To tell them apart, a flow checks for `reason` (or `session`): only a session's end has it; a line's or a command's has `ended` and `status`.
- **When the node stops** (a deploy that changes or removes it, Disable), the server closes its connections before it stops the node: open sessions are cut off without words, and the node log says each ended. No message leaves by done for them, so a flow that keeps something per session also lets it be forgotten (Forget after: the example's `forgetAfter`).
- **In Operate, right-click the node › Close sessions** (`close-sessions`) ends every open session, each with "This session was closed from Modcron."
- **Memory:** each connection is also charged what a session holds (the line being typed and what is typed ahead, 64 KB each, and its buffers: 160 KB), so *Most sessions* bounds it; each line's text is counted in the server's working memory as it is made (without room: "busy, try again shortly: the server is short of working memory for this line now"); the defaults are proven at 128 MB with two nodes of 4 sessions each sending lines at the limit. The connection's own idle limit becomes the *Idle limit* plus the *Deadline* plus a minute, a back-up for the session's.
- **A client is cut off at connect, without words, when the server has no room for another connection** (a limit of the server, not of this node, and so for commands too); *Most sessions* at its default keeps that from happening.
- The draft check warns when nothing is wired back to the reply connector: every line would get "No answer from the flow in time".

**Example: chat with an Agent** (the LLM plugin's Agent node), keeping what the Agent needs for each session by `payload.session`:

```
SSH In (Mode: interactive)
  → JS Function (Stores: chats)   message.payload.messages = store('chats').get(message.payload.session) || []; return message;
  → Agent                          Prompt: {{payload.line}}   Messages path: payload.messages   Result path: payload.agent
  → JS Function (Stores: chats)   const p = message.payload; store('chats').put(p.session, p.agent.messages, {forgetAfter: '1d'}); p.stdout = p.agent.answer + '\n'; return message;
  → SSH In's reply connector       (the answer is printed, then the prompt)
SSH In's done
  → JS Function (Stores: chats)   if (message.payload.reason) store('chats').delete(message.payload.session); return null;
What the Agent kept for a session is deleted when the session ends; forgetAfter catches any left behind (a session cut off by the node stopping, a server stop).
To end a session from the flow (on "bye", say), set payload.close to true.
```

### Moving from 0.2 to 0.3

- **SSH Response is removed: wire the answer back to SSH In.** After the update, a flow that still has an SSH Response node does not start that node: the draft check warns that the node type is not installed and names the way to answer instead, and other changes to your flows deploy as before. Connect the node that makes the answer to SSH In's reply connector and delete the SSH Response node; its *Standard output*, *Standard error*, *Exit code* and *Exit code path* settings are now SSH In's *Answer* settings, with the same defaults. A node of that type that is new or changed in a draft is an error.
- Until then, an SSH In whose flow wires nothing back answers every client with exit code 124 at the deadline.
- The payload no longer has `session` (it only served SSH Response).

## The service

Create an **SSH server** service (type `ssh`) under Services and pick it in each node's *Service* field.

| Field | Meaning |
|---|---|
| Host, Port, User | where to connect (port 22 by default) and the account |
| Private key | the text of a key file: OpenSSH (`BEGIN OPENSSH PRIVATE KEY`) or PEM (`BEGIN RSA PRIVATE KEY`, `BEGIN EC PRIVATE KEY`, `BEGIN PRIVATE KEY`); Ed25519, ECDSA and RSA. A key pasted into a one-line field is put back in shape. A secret field |
| Passphrase | the key's passphrase, if any. A secret field |
| Password | the account's password. A secret field |
| Use a key Modcron generates | off by default; on: the nodes sign in with a key Modcron generates for this service (see below), and *Private key* is not used |
| Expected host key | optional: the server's fingerprint (`SHA256:…`) or a `known_hosts` line |
| Don't check the host key | off by default |

Give a private key (pasted, or one Modcron generates), a password or both; with both, the key is tried first. Nothing of the server's own SSH set-up is used: no `~/.ssh/config`, no `~/.ssh/id_*` keys, no agent. Secrets never appear in errors, log lines, alarms or messages, and a key that cannot be read is said without the key.

### A key Modcron generates

With *Use a key Modcron generates* on, the service signs in with an Ed25519 key that Modcron makes and keeps:

- Until there is one, the nodes raise the alarm "No key yet: generate one".
- **In Operate, right-click an SSH node › Generate key** (the control action `generate-key`) on any SSH node of the service (refused in words if the service has a key). The node log shows the public key line, `ssh-ed25519 AAAA… modcron-<service>`: add it to the server's `~/.ssh/authorized_keys`.
- **Replace key** (`replace-key`, in the same menu) makes a new key (the next SSH connection signs in with it; remove the old line from `authorized_keys`). **Show public key** (`show-public-key`) writes the public key line to the node log again.
- The key belongs to the service: all its nodes use it. It is kept in the server's encrypted secrets file with the service (the service's own secrets, as the text of an OpenSSH private key named `key`), never shown, never in a log line, a message, an error or an export, and an import brings none. The secrets page lists it as kept by the SSH service, and the operator may delete it there: the nodes then say "No key yet" again.
- For a service of the whole server, Generate key and Replace key work only when called with a key, or by a user, that has a level for the whole server; without one they are refused in words, so one namespace's flow cannot replace the key the others use. A refused action is said in the node log and as the node's alarm.
- Removing the service in a deploy loses its generated key for good; rolling back brings the service back without it: generate again and update authorized_keys.
- A test run (simulate) makes no key and reads the one there is.
- **From 0.1.x:** 0.1 kept the key in a file in the plugin's data folder (`generated-keys/`). At its first use it is moved into the server's encrypted secrets file and the file deleted. A server service's key can only be moved by an action called with a level for the whole server: until then the file's key is used and the node log says so once; Show public key, called so, moves it.
- 0.1 kept a server service's key once per namespace that generated one; 0.2 keeps one per service. The first namespace to use it moves its key, and the other namespaces' files are deleted at their next use, each with a line in the node log: remove those keys' lines (ending `modcron-<service>`) from the server's `authorized_keys`.
- Going back to 0.1 after the move finds no key file ("No key yet"): generate a new key there, or stay on 0.2.

### The host key

- With *Expected host key* set, the server's key is checked against it exactly at every connect.
- Without it, the key the server shows at the first connect is **remembered** in the plugin's own data for the namespace (`remembered-host-keys.txt`, keyed by host and port), and its fingerprint is written to the node log, so you can compare it with the server's own (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server) and paste it into *Expected host key*. From then on it is checked at every connect.
- The "Remembered the host key" line is in the log of whichever node of the namespace connects first; the others find the key remembered and write nothing.
- The key is checked when an SSH connection is made. Nodes with the same settings share one SSH connection, so a change of the server's key shows at the next new connection (after a drop, or when the nodes restart), not on a connection already open.
- A key that does not match is refused **before anything is sent** (no password, no key signature, no command), in words naming both fingerprints, and the node raises its alarm.
- Nodes of several namespaces with the same service settings share one SSH connection, and its key is checked against the key each of them remembers: one namespace that remembers another key refuses the connection for all of them. After a key change, run `forget-host-key` in every namespace that uses the server.
- After a server's key was changed on purpose, **in Operate, right-click an SSH node › Forget host key** (`forget-host-key`; also from a Control node): it forgets the remembered key of that node's server in the namespace, and the key shown at the next connect is remembered. (Node API 0.4 has no actions on services, so it is an action of the nodes.)
- *Don't check the host key* accepts any key; the node log says so when the node starts. Anyone who can redirect the connection can then pose as the server and receive the password, the commands and the files.
- A server that keeps no plugin data cannot remember keys: set *Expected host key* there.

### The SSH connection

- Nodes whose services have the same settings (also under another name, in any namespace) share one SSH connection. Each node type declares it to the server (`connections()`, what `ssh`, 256 KB and 3 platform threads, measured), and the connection takes its place in the server's connections share before it connects. When the server has no room (`ConnectionsFull`) the nodes raise an alarm naming the setting (`modcron.connections.memory` or `modcron.connections.threads`) and try again.
- The connection is made when a node starts and kept up while any node uses it. A failed attempt raises the nodes' alarms in words (never a secret) and is tried again after 1, 2, 4 … 60 s. A connection that drops after it stayed up a while (a server closing idle connections) is made again at once, without an alarm. A keep-alive every 30 s finds a dead connection.
- A message that comes while the connection is down goes to the error output in the same words; one that comes while the first connection is being made waits for it (up to 20 s).

## Build

Needs Java 26 or newer and Maven. It compiles against the [Modcron Node API](https://github.com/modcron/modcron-node-api) (`com.modcron:modcron-node-api`; its [releases page](https://github.com/modcron/modcron-node-api/releases) has the jar and the `mvn install:install-file` command in its README). Its tests run on Modcron's engine and test harness, which are not public yet, so the full `mvn verify` cannot be run from outside yet. The Node API's annotation processor records the Node API version the jar was built against in `META-INF/modcron/node-api-version`; a server runs the plugin if it was built for the same major version as the server's Node API and a minor version that is not newer.

`mvn package` builds `target/modcron-nodes-ssh-<version>.jar` (about 2.5 MB). Its manifest carries the plugin descriptor (`Modcron-Plugin-Id`, `Modcron-Plugin-Repository: modcron/modcron-nodes-ssh`). `./release.sh --version X.Y.Z` makes a GitHub release of it: it sets the version in pom.xml in a commit of its own, releases that commit as tag `vX.Y.Z` with the jar and its SHA-256, then sets the next snapshot. `mvn verify` also checks the built jar (`JarContentsIT`): its own LICENSE and NOTICE, the bundled libraries' licence texts, the descriptor, and that the libraries are only under their relocated packages.

## Tests

Everything runs against an in-process Apache MINA SSHD server on 127.0.0.1 (`TestServer`), which runs a few made-up commands (no shell) and serves SFTP from a temporary folder; nothing tested calls out. The sign-in keys are made when the tests run (`TestKeys`); none is kept in the repository. The tests cover:

- sign-in: Ed25519 (through the JDK), ECDSA and RSA PEM keys, a key with a passphrase, a key pasted on one line, a password, security keys (Ed25519 and ECDSA stand-ins made by the test, on SSH In and SFTP In: touched, not touched and refused in words, `no-touch-required`, `verify-required`), a refused key falling back to the password, and a wrong key, wrong password, wrong or missing passphrase and broken key, each refused in words with an alarm and without the secret;
- a generated key: the alarm until there is one, generate and sign in once authorized, a second generate refused, replace and the old key no longer used, a server service's key written only with a level for the whole server, a key the operator deleted, the move of 0.1's key file (a namespace service at first use; a server service by a whole-server action), simulate, and no key material in a log line or the configuration an export is made of;
- the host key: remembered at first connect with its fingerprint in the log, a changed key refused before signing in (both fingerprints, an alarm), an expected fingerprint or `known_hosts` line matched and missed, `forget-host-key`, *Don't check*, and a server without plugin data;
- commands: exit codes, standard error, the output caps (and a character cut in two), the time limit, standard input, and that a command is never sent twice (time limit, a connection lost while it runs);
- every SFTP operation, and that a `replace` whose write fails leaves the old file and no temporary file;
- connection sharing between nodes and node types, a drop and reconnect, an unreachable server and its alarm, and the server's connections share refusing then giving room;
- SSH In answered by its reply connector (output, error and exit code; an answer that cannot be made), the deadline's exit code 124, a flow that cannot take the command, a node saved by 0.2, a client that leaves mid-command, input cut short by a dropped connection, input over the limit, and an answer counted in working memory before it is made (exactly, and refused in words without room);
- simulate (nothing connects) and the draft check's warnings and refusals (a key type the listening nodes do not take, named);
- SSH In in Interactive mode, with MINA's client at the keyboard: three turns of one session, typing while a line waits, Ctrl-C on a typed line and while waiting, Ctrl-D and `exit`, the idle limit (and none while a line waits), a non-zero exit code, the deadline, a line over 64 KB and typing ahead past 64 KB, *Answer: close when*, Close sessions, a client that leaves, lines piped without a terminal, a command in Interactive mode, the draft warning, and a node saved without *Mode* (`ssh` without a command told how to give one, with MINA's client and OpenSSH's, with and without a terminal); the line handling itself (echo, backspace across multi-byte characters, escape sequences, the limit);
- the small heap: two SSH Commands with 1 MB of output each, and two SFTP reads of 16 MB each, in a JVM of 128 MB that exits on running out of memory; each answer is a result or a refusal in words; and two SSH In commands at once, each with 1 MB of input answered by the reply connector with 1 MB of output, in a JVM with the image's heap and collector for 128 MB; and two SSH In nodes in Interactive mode with 4 sessions each, each sending lines at the 64 KB limit, in the same JVM;
- plugin unload: the plugin's class loader is collected after its SSH connections are stopped;
- the memory and threads an SSH connection holds, against what it declares.

Tests named *limit test* check a limit (an entry count, a size or a time).

## Licence

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). The bundled libraries' licences are in [LICENSES](LICENSES). Copyright 2026 Luumo Factory Limited.
