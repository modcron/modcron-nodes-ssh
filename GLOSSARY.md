# Glossary

Terms of this plugin. Modcron's own terms (message, node, service, alarm, simulate, working memory, plugin data,
control action) mean what Modcron's glossary says. In Modcron a **connection** is a line between two nodes, so
these texts always say **SSH connection** in full.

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

**Generated key** — An Ed25519 sign-in key Modcron makes for one service name in one namespace (`generate-key`,
`replace-key`), kept in the plugin's data folder readable by Modcron's user only, never exported. Its public key line
ends `modcron-<service>`.
_Avoid_: managed key, Modcron key

**Host key** — The key an SSH server proves itself with, checked before anything is sent to it.
_Avoid_: server key, server certificate

**Operation** — What one SFTP node does with each message: read, write, list, delete, rename or mkdir.

**Remembered host key** — The host key a server showed at the first connect from a namespace, kept in the plugin's
data for that namespace, keyed by host and port, and checked at every connect after. `forget-host-key` forgets it.
_Avoid_: known host, cached key

**SSH connection** — One signed-in connection to an SSH server, shared by every node whose service has the same
settings, kept up while any of them runs. Commands and SFTP operations each open a channel on it.
_Avoid_: session (MINA's word), connection (alone)

**SSH server** — The service type (`ssh`): where to connect, the account, how to sign in and how to check the host key.
_Avoid_: host (alone)
