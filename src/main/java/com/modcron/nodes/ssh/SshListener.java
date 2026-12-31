// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.ConnectionLease;
import com.modcron.node.ConnectionNeed;
import com.modcron.node.NodeError;
import com.modcron.node.OwnSecrets;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.function.Consumer;
import org.apache.sshd.common.AttributeRepository;
import org.apache.sshd.common.config.keys.u2f.SecurityKeyPublicKey;
import org.apache.sshd.common.session.Session;
import org.apache.sshd.core.CoreModuleProperties;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.auth.password.UserAuthPasswordFactory;
import org.apache.sshd.server.auth.pubkey.AuthorizedKeyEntriesPublickeyAuthenticator;
import org.apache.sshd.server.auth.pubkey.UserAuthPublicKeyFactory;
import org.apache.sshd.server.forward.RejectAllForwardingFilter;
import org.apache.sshd.server.session.ServerSession;

/**
 * The SSH server of one listening node (SFTP In, SSH In): Modcron's host key, sign-in by allowed
 * public keys (and, if the node allows it, one user name and password), and nothing but what the
 * node offers: no shell, no port forwarding, no agent, no X11. It never binds a port: the engine
 * binds, accepts, limits and charges the connections, and hands each to {@link #serve}.
 */
final class SshListener implements AutoCloseable {

  /** The name of Modcron's host key in the node's own secrets. */
  static final String HOST_KEY = "host-key";

  /** How long a client has to sign in. */
  static volatile Duration signInTime = Duration.ofSeconds(30);

  /** How long a session may be idle before it is closed. */
  static volatile Duration idleTime = Duration.ofMinutes(5);

  /**
   * After a failed sign-in, its address is refused at once for this long, doubling with each
   * failure in a row up to {@link #BACKOFF_MAX}; a sign-in that works, or a quiet spell twice the
   * longest wait, starts it again.
   */
  static volatile Duration backoffFirst = Duration.ofSeconds(1);

  static final Duration BACKOFF_MAX = Duration.ofSeconds(30);

  /** What the listening server holds itself (its configuration, its timer thread). */
  static final long LISTENER_BYTES = 16 * 1024;

  static final int LISTENER_THREADS = 1;

  /**
   * The most a client may send ahead on a channel before the server has taken it (the SSH channel
   * window). MINA's default is 2 MiB; what a client sent ahead sits in the session's buffers until
   * the node takes it, so the window is kept small and charged with each connection.
   */
  static final int CHANNEL_WINDOW = 64 * 1024;

  /**
   * What one connection holds in the plugin's own buffers beyond the engine's 32 KiB, given to the
   * engine as {@code SocketOptions.maxFrameBytes}, which charges 32 KiB and this a connection: the
   * session's keys and buffers (about 80 KiB measured on the server's side, ListenerMemoryTest) and
   * a channel window a client may fill before the node takes it ({@link #CHANNEL_WINDOW}).
   */
  static final int SESSION_BUFFER_BYTES = 96 * 1024 + CHANNEL_WINDOW;

  /**
   * What a listening node of this socket declares beyond what the engine charges per connection:
   * the server itself, and the platform threads its sessions run (an SFTP session runs one; a
   * command none).
   */
  static List<ConnectionNeed> needs(String socket, int mostSessions, int threadsPerSession) {
    return List.of(
        new ConnectionNeed(
            SshConnections.keyed("ssh-listen", socket == null ? "" : socket.strip()),
            "ssh-in",
            LISTENER_BYTES,
            LISTENER_THREADS + mostSessions * threadsPerSession));
  }

  /**
   * The password's secret, read at every sign-in: a changed secret restarts no node, so a value
   * kept from the start would stay the one that signs in.
   *
   * @param secret the secret's name
   * @param value its value now, or null if it is not set
   */
  record Password(String secret, Supplier<String> value) {}

  /** How it signs clients in and how many it takes. */
  record Options(
      String socket,
      AllowedKeys keys,
      String user,
      boolean allowPassword,
      Password password,
      int mostSessions,
      int threadsPerSession,
      int heldBytesPerSession) {
    Options(
        String socket,
        AllowedKeys keys,
        String user,
        boolean allowPassword,
        Password password,
        int mostSessions,
        int threadsPerSession) {
      this(socket, keys, user, allowPassword, password, mostSessions, threadsPerSession, 0);
    }

    @Override
    public String toString() {
      return "Options[socket=" + socket + ", keys=" + keys.size() + ", user=" + user + "]"; // no password
    }
  }

  /** What the listener needs from its node. */
  interface Side {
    ConnectionLease open(ConnectionNeed need);

    void info(String line);

    void warn(String line);
  }

  /** Session attributes: who signed in. */
  static final AttributeRepository.AttributeKey<String> USER = new AttributeRepository.AttributeKey<>();

  static final AttributeRepository.AttributeKey<String> KEY_FINGERPRINT =
      new AttributeRepository.AttributeKey<>();

  private final HandedChannels.Server server;
  private final Options options;
  private final Side side;
  private volatile ConnectionLease lease;
  private volatile boolean secretTroubleSaid;
  private volatile com.modcron.node.Registration registration;
  /** Per address: {failures in a row, refused until (nanoTime), last failure (nanoTime)}. */
  private final Map<String, long[]> failures = new HashMap<>();
  private final Map<String, long[]> refusedSaid = new HashMap<>();
  private volatile KeyPair hostKey;

  private SshListener(Options options, KeyPair hostKey, Side side) {
    this.options = options;
    this.side = side;
    this.hostKey = hostKey;
    JdkEd25519.register();
    server = HandedChannels.Server.create();
    server.setKeyPairProvider(session -> List.of(this.hostKey));
    server.setForwardingFilter(RejectAllForwardingFilter.INSTANCE);
    server.setAgentFactory(null);
    server.setShellFactory(null);
    server.setCommandFactory(null);
    server.setSubsystemFactories(List.of());
    server.setKeyboardInteractiveAuthenticator(null);
    server.setGSSAuthenticator(null);
    server.setHostBasedAuthenticator(null);
    CoreModuleProperties.AUTH_TIMEOUT.set(server, signInTime);
    CoreModuleProperties.IDLE_TIMEOUT.set(server, idleTime);
    CoreModuleProperties.MAX_AUTH_REQUESTS.set(server, 6);
    CoreModuleProperties.SERVER_IDENTIFICATION.set(server, "Modcron");
    CoreModuleProperties.WINDOW_SIZE.set(server, (long) CHANNEL_WINDOW);
    server.setSignatureFactories(
        SecurityKeySignatures.said(
            server.getSignatureFactories(),
            (session, key, why) ->
                failed(address(session), "key " + HostKeys.fingerprint(key) + " (" + why + ")", false)));
    server.setPublickeyAuthenticator(
        (user, key, session) -> {
          String from = address(session);
          // a key cannot be guessed, and clients offer several in turn: no back-off for keys
          AllowedKeys.Allowed allowed = userMatches(user) ? options.keys().match(key) : null;
          boolean ok = allowed != null;
          String fp = HostKeys.fingerprint(key);
          if (ok) {
            succeeded(from);
            session.setAttribute(USER, user);
            session.setAttribute(KEY_FINGERPRINT, fp);
            if (key instanceof SecurityKeyPublicKey<?>) {
              // the library checks a security key's signature with its line's options
              // (no-touch-required, verify-required) when it finds the line here
              session.setAttribute(AuthorizedKeyEntriesPublickeyAuthenticator.AUTHORIZED_KEY, allowed.entry());
            }
          } else {
            failed(
                from,
                "key " + fp + (userMatches(user) ? " (not an allowed public key)" : " (not the user name " + options.user() + ")"),
                false);
          }
          return ok;
        });
    if (options.allowPassword()) {
      server.setPasswordAuthenticator(
          (user, password, session) -> {
            String from = address(session);
            if (tooMany(from)) return false;
            boolean ok = false;
            if (userMatches(user)) {
              String now = read(options.password());
              ok =
                  now != null
                      && MessageDigest.isEqual(
                          password.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                          now.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            if (ok) {
              succeeded(from);
              session.setAttribute(USER, user);
            } else {
              failed(from, "a password for user " + safe(user), true);
            }
            return ok;
          });
    } else {
      server.setPasswordAuthenticator(null);
    }
    // the library's own list adds keyboard-interactive to any password, and nothing here answers it
    server.setUserAuthFactories(
        options.allowPassword()
            ? List.of(UserAuthPublicKeyFactory.INSTANCE, UserAuthPasswordFactory.INSTANCE)
            : List.of(UserAuthPublicKeyFactory.INSTANCE));
  }

  /**
   * Starts listening: the server's place in the connections share, then the engine's accept on
   * the node's socket, each accepted connection served on the engine's own thread for it.
   */
  static SshListener start(
      com.modcron.node.TriggerHost<?> host,
      Options options,
      KeyPair hostKey,
      Side side,
      Consumer<SshServer> offer)
      throws NodeError {
    SshListener l = new SshListener(options, hostKey, side);
    offer.accept(l.server);
    Thread t = Thread.currentThread();
    ClassLoader before = t.getContextClassLoader();
    t.setContextClassLoader(SshListener.class.getClassLoader());
    try {
      l.server.prepare();
    } finally {
      t.setContextClassLoader(before);
    }
    List<ConnectionNeed> needs = needs(options.socket(), options.mostSessions(), options.threadsPerSession());
    l.lease = side.open(needs.getFirst()); // ConnectionsFull: the engine tries the start again
    try {
      l.registration =
          host.sockets()
              .accept(
                  options.socket(),
                  new com.modcron.node.SocketOptions(
                      SESSION_BUFFER_BYTES + options.heldBytesPerSession(), null, options.mostSessions()),
                  connection -> l.serve(connection.channel()));
    } catch (NodeError | RuntimeException e) {
      l.close();
      throw e;
    }
    return l;
  }

  /** Runs one SSH session on a connection the engine accepted, until either end closes it. */
  void serve(java.nio.channels.SocketChannel channel) {
    Thread t = Thread.currentThread();
    ClassLoader before = t.getContextClassLoader();
    t.setContextClassLoader(SshListener.class.getClassLoader());
    try {
      server.serve(channel);
    } finally {
      t.setContextClassLoader(before);
    }
  }

  /** From the next connection on, clients see this host key. */
  void hostKey(KeyPair key) {
    hostKey = key;
  }

  private boolean userMatches(String user) {
    return options.user() == null || options.user().isBlank() || options.user().strip().equals(user);
  }

  static String safe(String s) {
    String t = s == null ? "" : s.replaceAll("\\p{Cntrl}", "?");
    return t.length() > 40 ? t.substring(0, 40) + "…" : t;
  }

  static String address(Session session) {
    SocketAddress a = session.getIoSession().getRemoteAddress();
    if (a instanceof InetSocketAddress i) {
      return i.getAddress() == null ? i.getHostString() : i.getAddress().getHostAddress();
    }
    return String.valueOf(a);
  }

  /** Whether this address is waiting out its back-off: it is refused at once. */
  private synchronized boolean tooMany(String from) {
    long[] f = failures.get(from);
    if (f == null) return false;
    long now = System.nanoTime();
    if (now - f[2] > 2 * BACKOFF_MAX.toNanos()) {
      failures.remove(from); // quiet long enough: start again
      return false;
    }
    return now < f[1];
  }

  /** A sign-in that worked: its address starts again with no back-off. */
  private synchronized void succeeded(String from) {
    failures.remove(from);
  }

  /**
   * The password's value now, or null if none signs in. Why none does is said once, until it can be
   * read again: the line of a refused sign-in may be held back for its address.
   */
  private String read(Password password) {
    String trouble;
    try {
      String now = password.value().get();
      if (now != null && !now.isEmpty()) {
        secretTroubleSaid = false;
        return now;
      }
      trouble = "is not set: every password sign-in is refused until it is set.";
    } catch (RuntimeException e) {
      trouble = "could not be read: every password sign-in is refused until it can be read.";
    }
    if (!secretTroubleSaid) {
      secretTroubleSaid = true;
      String line = "Secret '" + password.secret() + "' " + trouble;
      SshConnections.safely(() -> side.warn(line));
    }
    return null;
  }

  /**
   * A refused sign-in: said at most every 10 s per address; a wrong password also starts or
   * doubles the address's back-off.
   */
  private void failed(String from, String what, boolean backoff) {
    long now = System.nanoTime();
    String line = null;
    synchronized (this) {
      long[] f = backoff ? failures.computeIfAbsent(from, k -> new long[3]) : new long[3];
      f[0]++;
      long wait = Math.min(BACKOFF_MAX.toNanos(), backoffFirst.toNanos() << Math.min(f[0] - 1, 20));
      f[1] = now + wait;
      f[2] = now;
      String waitWords = backoff ? "; it waits " + Math.max(1, wait / 1_000_000_000L) + " s before it may try again" : "";
      if (failures.size() > 10_000) failures.clear(); // bounded under a flood of addresses
      long[] said = refusedSaid.computeIfAbsent(from, k -> new long[] {Long.MIN_VALUE, 0});
      if (said[0] != Long.MIN_VALUE && now - said[0] < 10_000_000_000L) {
        said[1]++;
      } else {
        line =
            "Refused a sign-in from "
                + from
                + " with "
                + what
                + (said[1] > 0 ? "; " + said[1] + " more refused from it since the last line" : "")
                + waitWords
                + ".";
        said[0] = now;
        said[1] = 0;
      }
      if (refusedSaid.size() > 10_000) refusedSaid.clear();
    }
    if (line != null) {
      String l = line;
      SshConnections.safely(() -> side.info(l));
    }
  }

  /** The sessions open now. */
  int sessions() {
    return server.served();
  }

  @Override
  public void close() {
    com.modcron.node.Registration r = registration;
    registration = null;
    if (r != null) {
      try {
        r.close(); // the engine stops accepting and closes the connections it handed over
      } catch (RuntimeException e) {
        // closed anyway
      }
    }
    server.closeAll();
    try {
      server.stop(true);
    } catch (IOException | RuntimeException e) {
      // stopped anyway
    }
    ConnectionLease l = lease;
    lease = null;
    if (l != null) {
      try {
        l.close();
      } catch (RuntimeException e) {
        // given back anyway
      }
    }
  }

  // ---- Modcron's host key

  /**
   * The node's host key from its own secrets, made (Ed25519) and kept there the first time.
   *
   * @return the key, and whether it was made now
   */
  static Made hostKey(OwnSecrets space) throws NodeError {
    var kept = space.get(HOST_KEY);
    if (kept.isPresent()) return new Made(GeneratedKeys.parse(kept.get(), "this node's host key"), false);
    String text = GeneratedKeys.newKeyText("host");
    space.put(HOST_KEY, text);
    return new Made(GeneratedKeys.parse(text, "this node's host key"), true);
  }

  record Made(KeyPair key, boolean made) {}

  /** The user name a session signed in as. */
  static String user(ServerSession s) {
    String u = s.getAttribute(USER);
    return u == null ? s.getUsername() : u;
  }

  /** The fingerprint of the key a session signed in with, or null (a password). */
  static String keyFingerprint(ServerSession s) {
    return s.getAttribute(KEY_FINGERPRINT);
  }
}
