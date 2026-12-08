# modcron-nodes-ssh

A Modcron plugin with SSH nodes: **SSH Command** runs a command on an SSH server, and **SFTP** reads, writes, lists, deletes, renames and makes files and folders there. Both sign in through an **SSH server** service, and nodes with the same service settings share one SSH connection.

Package `com.modcron.nodes.ssh`, artifact `com.modcron:modcron-nodes-ssh`, plugin id `modcron-nodes-ssh`. It uses [Apache MINA SSHD](https://mina.apache.org/sshd-project/) 2.20.1, shaded into the jar and relocated under `com.modcron.ssh.shaded`, so a server or another plugin with its own copy never meets it. **Which version for which server:** 0.1.x is for Modcron 0.3.0-rc1 (Node API 0.4); 0.2.x needs Node API 0.5 (it keeps the generated key in the server's secrets store) and does not load on 0.3.0-rc1.

**Status: beta.** The plugin has been tried against a real OpenSSH 10 server (a command, an SFTP round trip, a generated key accepted by the server, a host key remembered and a changed one refused). **Not tried:** other SSH servers, RSA and ECDSA keys, arm64. Its tests run against an SSH server of their own, started on this machine. It is young: expect rough edges, and tell us what you find.

Words used here are in [GLOSSARY.md](GLOSSARY.md).

## Node types

Both are in the palette category `ssh` (labelled "SSH").

| Node type | Id | What it does |
|---|---|---|
| SSH Command | `ssh-command` | Runs a command and puts `{exitCode, stdout, stderr, stdoutCut, stderrCut, durationMs}` at *Result path* (`payload` by default) |
| SFTP | `sftp` | One *Operation* per message: `read`, `write`, `list`, `delete`, `rename`, `mkdir` |

Failures go to the node's error output, in words. A test run (simulate) connects to nothing: it says what would run or move (the server, the command, the path, the mode and the size), so both node types are safe to simulate.

### SSH Command

- *Command* is the text you would type after `ssh user@host`; it runs in the account's login shell. It may hold `{{path}}` templates such as `{{payload.command}}`. Then the message decides what runs, and if a trigger upstream takes messages from outside the server (a webhook, MQTT, a chat), the draft check warns: "A message decides what runs on the SSH server of service '…'".
- *Standard input* (optional) is a path in the message; its text is given to the command, which then reads end of input. Without it the command reads end of input at once.
- *Time limit* (60 s by default, at most an hour): when it passes, the SSH channel is closed and the message goes to the error output. The command may still be running on the server.
- *Output cap*: standard output and standard error are each kept up to 1 MiB by default (at most 16 MiB), as text in the *Encoding* (UTF-8). Past the cap the text is cut and `stdoutCut` or `stderrCut` is true; the command is not stopped, because refusing would lose the result of a command that has already run. The node reserves the working memory for both caps before it sends the command, so a server short of memory refuses the message before anything runs.
- A non-zero exit is an ordinary result, unless *Non-zero exit is an error* is on: then the message, with its result, goes to the error output with the exit code and the last lines of standard error.
- **A command is never sent twice.** Once it may have reached the server, nothing is tried again, whatever happens (as for an HTTP POST). Only when the SSH connection is found broken before the command was sent is the connection made again, once, and the command sent there.

### SFTP

- *Path* (and *To* for rename) may hold `{{path}}` templates, with the same draft check warning as *Command*. A relative path starts in the account's home folder.
- **read**: the size is checked first, then the file is read into an attachment (*Attachment* names it; empty: the file's own name). Files over the *Size limit* (16 MiB by default, at most 256 MiB) are refused before anything is read. The node reserves working memory for the file first. The result is `{path, size, modified, attachment}`.
- **write**: the text at *Content* (`payload` by default; anything but text is written as its JSON text), or the attachment named in *Attachment*. *Mode*:
  - `replace` (default) writes to a hidden temporary name beside the file and renames it into place with OpenSSH's `posix-rename`, so a failed write leaves the old file as it was and removes the temporary file. On a server without `posix-rename` (and SFTP before version 5) the old file is removed just before the rename;
  - `create-new` refuses a file that exists;
  - `append` adds to the end; a failed append may leave part of it written.
- **list**: `[{name, size, modified, kind}]` (`kind` is `file`, `folder`, `link` or `other`), at most 10,000 entries (a larger folder is refused in words). *Pattern* is an optional glob on the name, such as `*.csv`.
- **delete** removes a file or an empty folder; **rename** refuses a *To* that exists; a missing *Path* is an error unless *Missing is fine* (then `deleted` or `renamed` is false). **mkdir** makes one folder; with *Parents* it makes the folders on the way and a folder that is there already is fine (as `mkdir -p`).
- *Time limit* (120 s by default): when it passes, the SFTP channel is closed and the message goes to the error output.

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
- The key belongs to the service: all its nodes use it. It is kept in the server's encrypted secrets store with the service (the service's own secrets, as the text of an OpenSSH private key named `key`), never shown, never in a log line, a message, an error or an export, and an import brings none. The secrets page lists it as kept by the SSH service, and the operator may delete it there: the nodes then say "No key yet" again.
- For a service of the whole server, Generate key and Replace key need a whole-server key: called with another, they are refused in words, so one namespace's flow cannot replace the key the others use. A refused action is said in the node log and as the node's alarm.
- Removing the service in a deploy loses its generated key for good; rolling back brings the service back without it: generate again and update authorized_keys.
- A test run (simulate) makes no key and reads the one there is.
- **From 0.1.x:** 0.1 kept the key in a file in the plugin's data folder (`generated-keys/`). At its first use it is moved into the secrets store and the file deleted. A server service's key can only be moved by an action with a whole-server key: until then the file's key is used and the node log says so once; Show public key with a whole-server key moves it.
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

- Nodes whose services have the same settings (also under another name, in any namespace) share one SSH connection. Each node type declares it to the server (`connections()`, what `ssh`, 256 KiB and 3 platform threads, measured), and the connection takes its place in the server's connections share before it connects. When the server has no room (`ConnectionsFull`) the nodes raise an alarm naming the setting (`modcron.connections.memory` or `modcron.connections.threads`) and try again.
- The connection is made when a node starts and kept up while any node uses it. A failed attempt raises the nodes' alarms in words (never a secret) and is tried again after 1, 2, 4 … 60 s. A connection that drops after it stayed up a while (a server closing idle connections) is made again at once, without an alarm. A keep-alive every 30 s finds a dead connection.
- A message that comes while the connection is down goes to the error output in the same words; one that comes while the first connection is being made waits for it (up to 20 s).

## Build

Needs Java 26 or newer and Maven. It compiles against the Modcron Node API (`com.modcron:modcron-node-api`), and its tests run on the Modcron engine and test harness, which are not published yet. **This repository cannot be built from outside yet.** The Node API's annotation processor records the Node API version the jar was built against in `META-INF/modcron/node-api-version`; a server runs the plugin if it was built for the same major version as the server's Node API and a minor version that is not newer.

`mvn package` builds `target/modcron-nodes-ssh-<version>.jar` (about 2.5 MB). Its manifest carries the plugin descriptor (`Modcron-Plugin-Id`, `Modcron-Plugin-Repository: modcron/modcron-nodes-ssh`). `./release.sh --version X.Y.Z` makes a GitHub release of it: it sets the version in pom.xml in a commit of its own, releases that commit as tag `vX.Y.Z` with the jar and its SHA-256, then sets the next snapshot. `mvn verify` also checks the built jar (`JarContentsIT`): its own LICENSE and NOTICE, the bundled libraries' licence texts, the descriptor, and that the libraries are only under their relocated packages.

## Tests

Everything runs against an in-process Apache MINA SSHD server on 127.0.0.1 (`TestServer`), which runs a few made-up commands (no shell) and serves SFTP from a temporary folder; nothing tested calls out. The sign-in keys are made when the tests run (`TestKeys`); none is kept in the repository. The tests cover:

- sign-in: Ed25519 (through the JDK), ECDSA and RSA PEM keys, a key with a passphrase, a key pasted on one line, a password, a refused key falling back to the password, and a wrong key, wrong password, wrong or missing passphrase and broken key, each refused in words with an alarm and without the secret;
- a generated key: the alarm until there is one, generate and sign in once authorized, a second generate refused, replace and the old key no longer used, a server service's key written only with a whole-server key, a key the operator deleted, the move of 0.1's key file (a namespace service at first use; a server service by a whole-server action), simulate, and no key material in a log line or the configuration an export is made of;
- the host key: remembered at first connect with its fingerprint in the log, a changed key refused before signing in (both fingerprints, an alarm), an expected fingerprint or `known_hosts` line matched and missed, `forget-host-key`, *Don't check*, and a server without plugin data;
- commands: exit codes, standard error, the output caps (and a character cut in two), the time limit, standard input, and that a command is never sent twice (time limit, a connection lost while it runs);
- every SFTP operation, and that a `replace` whose write fails leaves the old file and no temporary file;
- connection sharing between nodes and node types, a drop and reconnect, an unreachable server and its alarm, and the server's connections share refusing then giving room;
- simulate (nothing connects) and the draft check's warnings and refusals;
- the small heap: two SSH Commands with 1 MiB of output each, and two SFTP reads of 16 MiB each, in a JVM of 128 MB that exits on running out of memory; each answer is a result or a refusal in words;
- plugin unload: the plugin's class loader is collected after its SSH connections are stopped;
- the memory and threads an SSH connection holds, against what it declares.

Tests named *limit test* check a limit (an entry count, a size or a time).

## Licence

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). The bundled libraries' licences are in [LICENSES](LICENSES). Copyright 2026 Luumo Factory Limited.
