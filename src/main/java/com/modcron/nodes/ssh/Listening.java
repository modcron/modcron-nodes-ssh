// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.ConnectionLease;
import com.modcron.node.ConnectionNeed;
import com.modcron.node.DraftView;
import com.modcron.node.NodeError;
import com.modcron.node.Problem;
import com.modcron.node.TriggerHost;
import java.util.List;
import tools.jackson.databind.JsonNode;

/**
 * What SFTP In and SSH In share: the fields that say how they listen and whom they let in, their
 * draft check, and starting the listener with Modcron's host key.
 */
final class Listening {
  private Listening() {}

  static final int MAX_SESSIONS = 64;

  static final String SOCKET_HELP =
      "Where this node listens: one of the server's TCP sockets, or a port of its own such as"
          + " 2222/tcp where the server allows any port (modcron.sockets.allow-any-port). One node"
          + " per socket. Clients connect with ssh -p <port> or sftp -P <port>. Each node has its"
          + " own SSH host key (its fingerprint is in the node log), so each port is its own server"
          + " to clients, which remember keys per host and port anyway.";

  static final String KEYS_HELP =
      "The public keys that may sign in, one per line, as in an authorized_keys file (ssh-ed25519"
          + " AAAA… name): ssh-ed25519, ecdsa and rsa keys, and security keys (sk-ssh-ed25519,"
          + " sk-ecdsa). A security key must be touched at each sign-in, unless no-touch-required is"
          + " before the key in its line; verify-required there also asks for its PIN or"
          + " fingerprint. Other options before a key are ignored. Lines starting with # are left out. With no keys listed, every key is refused.";

  static final String PASSWORD_SWITCH_HELP =
      "Off by default. On: the User name and Password below also sign in, for devices that cannot"
          + " use a key (cameras, scanners and printers often cannot). A key is safer: a password can"
          + " be guessed, so failed tries are limited per client address.";

  static final String USER_HELP =
      "Optional. When set, a client must sign in with this user name, with a key or the password."
          + " Needed when a password is allowed.";

  static final String PASSWORD_HELP =
      "The password, when Also allow a password is on: the name of a secret. Never shown, logged"
          + " or put in a message. Read at each sign-in, so a change counts at once. Connections that"
          + " are already open stay open (reset the node to close them).";

  static final String SESSIONS_HELP =
      "The most clients connected at once, 1 to 64 (and no more than the socket allows); one more"
          + " is turned away by the server until one leaves.";

  /** The draft check of the shared fields. */
  static void check(
      String socket,
      String allowedKeys,
      Boolean alsoPassword,
      String user,
      String password,
      Integer mostSessions,
      DraftView draft,
      String thisType,
      List<Problem> problems) {
    if (socket == null || socket.isBlank()) {
      problems.add(Problem.error("socket", "Choose where this node listens: a socket, or a port such as 2222/tcp."));
    }
    // the engine's own draft check refuses a socket it does not have, one of the other protocol,
    // a port not allowed, and a second node on one socket
    AllowedKeys.check("allowedKeys", allowedKeys, problems);
    boolean pw = Boolean.TRUE.equals(alsoPassword);
    if (AllowedKeys.parse(allowedKeys).size() == 0 && !pw) {
      problems.add(Problem.error("allowedKeys", "Give at least one public key, or allow a password."));
    }
    if (pw) {
      if (user == null || user.isBlank()) problems.add(Problem.error("user", "A password needs a User name."));
      if (password == null || password.isBlank()) {
        problems.add(Problem.error("password", "Choose the secret that holds the password."));
      } else if (draft != null && !draft.secretExists(password)) {
        problems.add(Problem.warning("password", "No secret named '" + password + "'."));
      }
    }
    if (mostSessions != null && (mostSessions < 1 || mostSessions > MAX_SESSIONS)) {
      problems.add(Problem.error("mostSessions", "Most sessions is 1 to 64."));
    }
  }

  static int sessions(Integer mostSessions) {
    return mostSessions == null ? 4 : mostSessions;
  }

  /** The options the listener runs with; the password's secret must be set. */
  static SshListener.Options options(
      TriggerHost<?> host,
      String socket,
      String allowedKeys,
      Boolean alsoPassword,
      String user,
      String password,
      Integer mostSessions,
      int threadsPerSession)
      throws NodeError {
    return options(host, socket, allowedKeys, alsoPassword, user, password, mostSessions, threadsPerSession, 0);
  }

  /**
   * The options the listener runs with, each connection also charged {@code heldBytesPerSession}:
   * what a session holds beyond the SSH connection's own buffers.
   */
  static SshListener.Options options(
      TriggerHost<?> host,
      String socket,
      String allowedKeys,
      Boolean alsoPassword,
      String user,
      String password,
      Integer mostSessions,
      int threadsPerSession,
      int heldBytesPerSession)
      throws NodeError {
    boolean pw = Boolean.TRUE.equals(alsoPassword);
    SshListener.Password secret = null;
    if (pw) {
      String value = password == null ? null : host.secret(password);
      if (value == null || value.isEmpty()) {
        throw new NodeError("Also allow a password is on, but secret '" + password + "' is not set.");
      }
      secret = new SshListener.Password(password, () -> host.secret(password));
    }
    return new SshListener.Options(
        socket.strip(),
        AllowedKeys.parse(allowedKeys),
        user == null ? null : user.strip(),
        pw,
        secret,
        sessions(mostSessions),
        threadsPerSession,
        heldBytesPerSession);
  }

  /** Starts the listener with Modcron's host key, saying its fingerprint in the node log. */
  static SshListener start(
      TriggerHost<?> host, SshListener.Options options, java.util.function.Consumer<org.apache.sshd.server.SshServer> offer)
      throws NodeError {
    SshListener.Made made = SshListener.hostKey(host.ownSecrets());
    String fp = HostKeys.fingerprint(made.key().getPublic());
    host.log()
        .info(
            (made.made() ? "Made this node's SSH host key: " : "This node's SSH host key: ")
                + fp
                + " (ssh-ed25519). Clients can pin it: ssh-keygen -lf shows the same for the line"
                + " in their known_hosts.");
    return SshListener.start(host, options, made.key(), side(host), offer);
  }

  static SshListener.Side side(TriggerHost<?> host) {
    return new SshListener.Side() {
      @Override
      public ConnectionLease open(ConnectionNeed need) {
        return host.connections().open(need);
      }

      @Override
      public void info(String line) {
        host.log().info(line);
      }

      @Override
      public void warn(String line) {
        host.log().warn(line);
      }
    };
  }

  /** The control action rotate-host-key: a new host key, used from the next connection. */
  static void rotate(TriggerHost<?> host, SshListener listener) {
    try {
      String text = GeneratedKeys.newKeyText("host");
      host.ownSecrets().put(SshListener.HOST_KEY, text);
      var key = GeneratedKeys.parse(text, "this node's host key");
      if (listener != null) listener.hostKey(key);
      host.log()
          .info(
              "Made a new SSH host key for this node: "
                  + HostKeys.fingerprint(key.getPublic())
                  + ". Clients that remembered the old one will refuse it until they forget it.");
    } catch (NodeError e) {
      host.log().warn("Could not make a new host key: " + Why.of(e));
      throw new IllegalStateException(e.getMessage());
    }
  }
}
