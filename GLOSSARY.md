# Glossary

Terms of this plugin. Modcron's own terms (message, node, service, alarm, simulate, working memory, plugin data,
control action) mean what Modcron's glossary says. In Modcron a **connection** is a line between two nodes, so
these texts always say **SSH connection** in full.

**Allowed public keys** — The keys that may sign in to SFTP In or SSH In, one per line as in `authorized_keys`:
Ed25519, ECDSA and RSA keys, and security keys.

**Caller (SSH In)** — A client whose command waits for its answer. The engine holds it until a message reaches SSH In's
reply connector (the answer: standard output, standard error, exit code; once), the deadline passes (exit code 124), or
the client leaves. In a session, each line has a caller of its own.
_Avoid_: request, call

**Command** — The text SSH Command sends to the server to run, once per message, in the account's login shell. A
command that may have reached the server is never sent again.
_Avoid_: script, job

**Cut** — What happens to standard output or standard error past the output cap: the rest is not kept and
`stdoutCut` or `stderrCut` is true. The command itself runs on.
_Avoid_: truncated, overflow

**Expected host key** — The host key a service names (a `SHA256:` fingerprint or a `known_hosts` line); when set, it is
the only key accepted, at every connect.
_Avoid_: pinned key, trusted key

**Fingerprint** — A host key's SHA-256 hash as OpenSSH shows it: `SHA256:` and 43 characters of base64.

**Generated key** — An Ed25519 sign-in key Modcron makes for one service (`generate-key`,
`replace-key`), kept in the service's own secrets in the server's encrypted secrets file, never shown or exported. Its public key line
ends `modcron-<service>`.
_Avoid_: managed key, Modcron key

**Host key** — The key an SSH server proves itself with, checked before anything is sent to it.
_Avoid_: server key, server certificate

**Line (SSH In)** — What a person enters in a session up to Enter (a line feed without a terminal), at most 64 KB:
one message. Lines typed while one waits for its answer are kept, up to 64 KB, and sent after it.

**Modcron's host key** — The Ed25519 key an SFTP In or SSH In node proves itself with to its clients, made at its first
start and kept in the node's own secrets; `rotate-host-key` replaces it.

**Operation** — What one SFTP node does with each message: read, write, list, delete, rename or mkdir.

**Remembered host key** — The host key a server showed at the first connect from a namespace, kept in the plugin's
data for that namespace, keyed by host and port, and checked at every connect after. `forget-host-key` forgets it.
_Avoid_: known host, cached key


**Reply connector** — SSH In's input for the answer: a message wired back to it answers the caller its request came
from. The only way to answer; SSH Response is removed.

**Security key** — A hardware key (FIDO) that holds the private key and signs only when touched: `sk-ssh-ed25519`,
`sk-ecdsa` in Allowed public keys. Each sign-in needs the touch unless its line says `no-touch-required`;
`verify-required` also needs its PIN or fingerprint.
_Avoid_: FIDO key, U2F key, hardware token

**Session (SSH In)** — In Interactive mode, what passes between SSH In and one client that asked for a shell: from sign-in until
it is closed (Ctrl-D or `exit`, the end of the input, the idle limit, the answer's Close when, Close sessions, the node
stopping) or the client leaves. Each line entered is one message with the session's id; one line waits for its answer at a
time. Its end is one message on done, with the reason, except when the node stops: then the server cuts the connection and
there is no message. Not an MQTT broker session, not a Bridge session.
_Avoid_: chat, conversation (alone), shell, connection

**SSH connection** — One signed-in connection to an SSH server, shared by every node whose service has the same
settings, kept up while any of them runs. Commands and SFTP operations each open a channel on it.
_Avoid_: session (MINA's word for it; in this plugin a session is SSH In's), connection (alone)

**SSH In's Mode** — `commands` (the default, and what a node saved without it gets): each command starts a flow.
`interactive`: a shell request opens a session as well; commands work as before.

**SSH server** — The service type (`ssh`): where to connect, the account, how to sign in and how to check the host key.
_Avoid_: host (alone)
