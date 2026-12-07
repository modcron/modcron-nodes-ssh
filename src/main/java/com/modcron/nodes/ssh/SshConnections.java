// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.ConnectionLease;
import com.modcron.node.ConnectionNeed;
import com.modcron.node.ConnectionsFull;
import com.modcron.node.NodeError;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.DoubleSupplier;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.config.hosts.HostConfigEntryResolver;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.keyprovider.KeyIdentityProvider;
import org.apache.sshd.common.session.SessionHeartbeatController;
import org.apache.sshd.core.CoreModuleProperties;

/**
 * The SSH connections of the plugin. Nodes whose SSH services have the same settings share one SSH
 * connection; each node holds a {@link Link} to it. There is one registry per plugin class loader,
 * so one per server.
 *
 * <p>An SSH connection is kept up for as long as any link is open: it connects on a thread of its
 * own, and when it is lost or cannot be made it tries again after 1, 2, 4 … up to 60 seconds, each
 * 20 % earlier or later at random. A connection that drops after it stayed up a while is made again
 * at once, without an alarm (servers close idle connections); only an attempt that fails raises the
 * nodes' alarms, in words that never hold a secret. Before it connects it takes its place in the
 * server's connections share ({@link ConnectionNeed}); a refusal ({@link ConnectionsFull}) is an
 * alarm and a later try, never a failure.
 *
 * <p>The host key is checked during the key exchange, before any password or key is sent: against
 * the service's Expected host key, or the keys remembered in the namespaces of the nodes using it.
 * Each node then checks the key against its own namespace's remembered key before it uses the
 * connection ({@link Link#session}).
 */
final class SshConnections {
  private SshConnections() {}

  /** The most seconds between two connection attempts. */
  static final int MAX_BACKOFF_SECONDS = 60;

  /** How long an SSH connection must stay up before a drop is made good at once. */
  static final long STABLE_SECONDS = 30;

  /** Milliseconds in a second of waiting and of staying up: tests make it shorter. */
  static volatile long unitMillis = 1000;

  /** A factor from 0.8 to 1.2 for each wait, so nodes that lost one server do not retry in step. */
  static volatile DoubleSupplier jitter =
      () -> 0.8 + 0.4 * java.util.concurrent.ThreadLocalRandom.current().nextDouble();

  /** The time limit for reaching the server (TCP connect and key exchange). */
  static volatile Duration connectTimeout = Duration.ofSeconds(10);

  /** The time limit for signing in. */
  static volatile Duration authTimeout = Duration.ofSeconds(15);

  /** How long a message waits for a connection that is being made. */
  static volatile Duration firstConnectWait = Duration.ofSeconds(20);

  /** A keep-alive every this often; three unanswered end the connection (then it reconnects). */
  static volatile Duration heartbeat = Duration.ofSeconds(30);

  /**
   * What an open SSH connection holds: measured under 150 KiB with a command run on it, the test
   * server's side included (SshMemoryTest), with room for a channel's buffers on top.
   */
  static final long CONNECTION_BYTES = 256 * 1024;

  /**
   * The platform threads an SSH connection's client runs: its I/O worker, the worker that resumes
   * reads, and its timer (counted in SshMemoryTest).
   */
  static final int CONNECTION_THREADS = 3;

  /** What the nodes' config names: an SSH server and how to sign in, from the service. */
  record Settings(
      String host,
      int port,
      String user,
      String privateKey,
      String passphrase,
      String password,
      String expectedHostKey,
      boolean dontCheckHostKey,
      boolean generatedKey,
      String service,
      String namespace) {

    /** Settings without a generated key's place: for words and for the deploy's declaration. */
    static Settings of(SshService s) {
      return of(s, null, null);
    }

    /**
     * The settings of a service of this name, used from this namespace: a generated key is the
     * service's own, so nodes of different namespaces do not share an SSH connection signed in
     * with one (each finds the service its namespace names).
     */
    static Settings of(SshService s, String service, String namespace) {
      boolean generated = Boolean.TRUE.equals(s.generatedKey());
      return new Settings(
          s.host() == null ? "" : s.host().strip(),
          s.portOrDefault(),
          s.user() == null ? "" : s.user().strip(),
          s.privateKey(),
          s.passphrase(),
          s.password(),
          SshService.blank(s.expectedHostKey()) ? null : s.expectedHostKey().strip(),
          Boolean.TRUE.equals(s.dontCheckHostKey()),
          generated,
          generated ? service : null,
          generated ? namespace : null);
    }

    /** Where it connects, for words: {@code user@host:port}. Never a secret. */
    String address() {
      return user + "@" + server();
    }

    /** The server, for words: {@code host:port}. */
    String server() {
      return (host.contains(":") ? "[" + host + "]" : host) + ":" + port;
    }

    /** How the server is known in the remembered host keys. */
    String serverId() {
      return HostKeys.serverId(host, port);
    }

    /**
     * What makes two nodes share an SSH connection: every setting, the secret ones only as a hash,
     * so the key itself is never a secret.
     */
    // Known gap, accepted: with a generated key, the deploy's declaration (connections(config,
    // services)) cannot see the namespace, so identical settings in two namespaces, both on
    // generated keys, open two SSH connections (registryKey) but are charged one place: one
    // uncounted connection, 256 KiB and 3 threads.
    String key() {
      return keyed(
          "ssh-connection",
          host.toLowerCase(java.util.Locale.ROOT),
          String.valueOf(port),
          user,
          privateKey,
          passphrase,
          password,
          expectedHostKey,
          String.valueOf(dontCheckHostKey),
          generatedKey ? "generated-key:" + service : "");
    }

    /**
     * What makes two nodes share one SSH connection here: the settings, and for a generated key
     * also the namespace it is used from (a service of that name there may be another).
     */
    String registryKey() {
      return key() + (generatedKey && namespace != null ? "\n" + namespace : "");
    }

    /** The place an SSH connection of these settings takes in the server's connections share. */
    ConnectionNeed need() {
      return new ConnectionNeed(key(), "ssh", CONNECTION_BYTES, CONNECTION_THREADS);
    }

    @Override
    public String toString() {
      return "Settings[" + address() + "]"; // never the secrets
    }
  }

  /** What a link needs from its node: the server's share, its namespace's store, its log and alarm. */
  interface NodeSide {
    /** {@code host.connections().open(need)}. */
    ConnectionLease open(ConnectionNeed need);

    /**
     * The namespace's remembered host keys.
     *
     * @throws NodeError when this server keeps no plugin data (the words say so)
     */
    HostKeys.Store store() throws NodeError;

    /**
     * The key Modcron generated for the node's service, or null if it has none.
     *
     * @throws NodeError when it cannot be had (the words say why)
     */
    default KeyPair generatedKey() throws NodeError {
      return null;
    }

    void info(String line);

    void warn(String line);

    void alarm(String text);

    void clearAlarm();
  }

  private static final Map<String, Connection> CONNECTIONS = new HashMap<>();

  /** Links a node to the shared SSH connection of these settings, made if it is the first. */
  static Link attach(Settings settings, NodeSide side) {
    JdkEd25519.register();
    Link link;
    Connection c;
    synchronized (CONNECTIONS) {
      c = CONNECTIONS.get(settings.registryKey());
      if (c == null || c.closed) {
        c = new Connection(settings);
        CONNECTIONS.put(settings.registryKey(), c);
      }
      link = new Link(c, side);
      c.links.add(link);
    }
    c.start();
    link.catchUp();
    return link;
  }

  /** How many SSH connections are open now (tests). */
  static int open() {
    synchronized (CONNECTIONS) {
      return CONNECTIONS.size();
    }
  }

  /** Wakes the connection of these settings, if any, to try again now (after a forget). */
  static void tryAgainNow(Settings settings) {
    Connection c;
    synchronized (CONNECTIONS) {
      c = CONNECTIONS.get(settings.registryKey());
    }
    if (c != null) c.wake();
  }

  /** One node's hold on a shared SSH connection. */
  static final class Link implements AutoCloseable {
    final Connection connection;
    final NodeSide side;
    private volatile boolean closed;

    /** The connection generation whose host key this node has checked, and what it found. */
    private long checkedGeneration = -1;

    private String distrust;

    Link(Connection connection, NodeSide side) {
      this.connection = connection;
      this.side = side;
    }

    /** A node that joins a connection that is up checks its key, and is told an alarm raised. */
    void catchUp() {
      String alarm;
      synchronized (connection.state) {
        alarm = connection.alarmText;
      }
      if (alarm != null) safely(() -> side.alarm(alarm));
      if (connection.settings.dontCheckHostKey()) {
        safely(
            () ->
                side.warn(
                    "Don't check the host key is on for "
                        + connection.settings.server()
                        + ": any host key is accepted, so whoever answers there is trusted."));
      }
    }

    /**
     * The SSH connection, once it is up and its host key is one this node's namespace trusts.
     * Waits for a connection being made, at most {@code wait}.
     *
     * @throws NodeError in words when it is not up (and why), or its host key is refused here
     */
    ClientSession session(Duration wait) throws NodeError {
      Connection.Up up = connection.awaitUp(wait);
      check(up);
      return up.session;
    }

    /**
     * The SSH connection broke before a command was sent on it: made again now (no back-off),
     * once. Waits for the new one as {@link #session} does.
     */
    ClientSession reconnect(ClientSession broken, Duration wait) throws NodeError {
      connection.dropped(broken);
      return session(wait);
    }

    private void check(Connection.Up up) throws NodeError {
      String refused;
      synchronized (this) {
        if (checkedGeneration != up.generation) {
          distrust = connection.trust(up, side);
          checkedGeneration = up.generation;
        }
        refused = distrust;
      }
      if (refused != null) {
        safely(() -> side.alarm(alarmText(refused)));
        throw new NodeError(refused);
      }
    }

    @Override
    public void close() {
      if (closed) return;
      closed = true;
      connection.leave(this);
    }
  }

  /** One SSH connection, shared by the links of its settings. */
  static final class Connection {
    final Settings settings;
    final List<Link> links = new CopyOnWriteArrayList<>();
    final Object state = new Object();
    volatile boolean closed;

    /** The connection while it is up, else null. Guarded by {@link #state}. */
    private Up up;

    /** Counts the SSH connections made. */
    private long generation;

    /** Why the last attempt failed, said to a message that comes meanwhile; null while trying. */
    private String down;

    /** The alarm raised on every link now, or null. */
    private String alarmText;

    private boolean wakeNow;
    private Thread thread;
    private SshClient client;

    record Up(ClientSession session, long generation, PublicKey serverKey) {}

    Connection(Settings settings) {
      this.settings = settings;
    }

    synchronized void start() {
      if (thread == null) {
        thread =
            Thread.ofVirtual()
                .name("ssh-" + settings.server())
                .start(this::maintain);
      }
    }

    void leave(Link link) {
      boolean last;
      synchronized (CONNECTIONS) {
        links.remove(link);
        last = links.isEmpty();
        if (last) {
          closed = true;
          CONNECTIONS.remove(settings.registryKey(), this);
        }
      }
      if (last) {
        wake();
        Thread t;
        synchronized (this) {
          t = thread;
        }
        if (t != null) {
          t.interrupt();
          try {
            t.join(5_000); // the client and its threads are stopped on the way out
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
          }
        }
      }
    }

    void wake() {
      synchronized (state) {
        wakeNow = true;
        state.notifyAll();
      }
    }

    /** A link found the connection broken: it is closed and made again at once. */
    void dropped(ClientSession broken) {
      synchronized (state) {
        if (up != null && up.session == broken) {
          up = null;
          wakeNow = true;
        }
        state.notifyAll();
      }
      try {
        broken.close(true);
      } catch (RuntimeException e) {
        // closing anyway
      }
    }

    Up awaitUp(Duration wait) throws NodeError {
      long end = System.nanoTime() + wait.toNanos();
      synchronized (state) {
        while (true) {
          if (up != null && up.session.isOpen() && up.session.isAuthenticated()) return up;
          if (closed) throw new NodeError("The node is stopping: no SSH connection is used now.");
          if (down != null) {
            throw new NodeError(down);
          }
          long left = end - System.nanoTime();
          if (left <= 0) {
            throw new NodeError(
                "Could not connect to "
                    + settings.server()
                    + " within "
                    + Math.max(1, wait.toSeconds())
                    + " s; still trying.");
          }
          try {
            state.wait(Math.max(1, left / 1_000_000));
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new NodeError("Stopped while waiting for the SSH connection to " + settings.server());
          }
        }
      }
    }

    // ---- host keys

    /** The verifier's answer, kept for the words after a refusal. */
    private volatile String hostKeyRefusal;

    /**
     * Whether the key the server shows may be trusted, before anything is sent: called by MINA
     * during the key exchange.
     */
    private boolean verify(PublicKey key) {
      hostKeyRefusal = null;
      if (settings.dontCheckHostKey()) return true;
      String shown = HostKeys.fingerprint(key);
      if (settings.expectedHostKey() != null) {
        HostKeys.Expected expected;
        try {
          expected = HostKeys.parseExpected(settings.expectedHostKey());
        } catch (IllegalArgumentException e) {
          hostKeyRefusal = e.getMessage() + " Nothing was sent to " + settings.server() + ".";
          return false;
        }
        if (expected.matches(key)) return true;
        hostKeyRefusal =
            "Refused "
                + settings.server()
                + ": its host key is "
                + shown
                + ", but Expected host key is "
                + expected.fingerprint()
                + ". Nothing was sent. If the server's key was changed on purpose, put the new"
                + " fingerprint in Expected host key.";
        return false;
      }
      boolean anyStore = false;
      String line = HostKeys.line(key);
      for (Link l : links) {
        HostKeys.Store store;
        try {
          store = l.side.store();
        } catch (NodeError e) {
          continue;
        }
        anyStore = true;
        String remembered;
        try {
          remembered = store.get(settings.serverId());
        } catch (IOException e) {
          hostKeyRefusal =
              "Could not read the remembered host key of "
                  + settings.server()
                  + " ("
                  + e.getMessage()
                  + "). Nothing was sent.";
          return false;
        }
        if (remembered != null && !sameKey(remembered, line)) {
          hostKeyRefusal = mismatch(shown, HostKeys.fingerprintOfLine(remembered));
          return false;
        }
      }
      if (!anyStore) {
        hostKeyRefusal =
            "This server keeps no plugin data, so the host key of "
                + settings.server()
                + " cannot be remembered: set Expected host key in the SSH service. Its key is "
                + shown
                + ". Nothing was sent.";
        return false;
      }
      return true;
    }

    String mismatch(String shown, String remembered) {
      return "Refused "
          + settings.server()
          + ": its host key is "
          + shown
          + ", but the key remembered at first connect is "
          + remembered
          + ". Nothing was sent. If the server's key was changed on purpose, in Operate,"
          + " right-click this node › Forget host key, or put the new fingerprint in Expected host key.";
    }

    /**
     * A node's own check of a connection that is up: remembers the key in its namespace at first
     * connect (and says its fingerprint), or refuses one its namespace remembers otherwise.
     *
     * @return null if it may use the connection, or the words why not
     */
    String trust(Up up, NodeSide side) {
      if (settings.dontCheckHostKey() || settings.expectedHostKey() != null) return null;
      HostKeys.Store store;
      try {
        store = side.store();
      } catch (NodeError e) {
        return "This server keeps no plugin data, so the host key of "
            + settings.server()
            + " cannot be remembered: set Expected host key in the SSH service.";
      }
      String line = HostKeys.line(up.serverKey());
      String shown = HostKeys.fingerprint(up.serverKey());
      try {
        String before = store.get(settings.serverId());
        if (before == null) {
          String now = store.rememberIfAbsent(settings.serverId(), line);
          if (sameKey(now, line)) {
            safely(
                () ->
                    side.info(
                        "Remembered the host key of "
                            + settings.server()
                            + " at first connect: "
                            + shown
                            + ". It is checked at every connect from now on; compare it with the"
                            + " server's own (ssh-keygen -lf on the server's host key file), and"
                            + " paste it into Expected host key to pin it."));
            return null;
          }
          before = now;
        }
        return sameKey(before, line) ? null : mismatch(shown, HostKeys.fingerprintOfLine(before));
      } catch (IOException e) {
        return "Could not remember the host key of "
            + settings.server()
            + " in this namespace's plugin data ("
            + e.getMessage()
            + ").";
      }
    }

    private static boolean sameKey(String lineA, String lineB) {
      return HostKeys.fingerprintOfLine(lineA).equals(HostKeys.fingerprintOfLine(lineB));
    }

    // ---- the connection's own thread

    private void maintain() {
      // the SSH library finds some of its parts through the context class loader, and its threads
      // (made from this one) keep it: this plugin's, never the node's or the server's
      Thread.currentThread().setContextClassLoader(SshConnections.class.getClassLoader());
      try {
        loop();
      } finally {
        Up last;
        synchronized (state) {
          last = up;
          up = null;
          state.notifyAll();
        }
        if (last != null) closeQuietly(last.session);
        SshClient c = client;
        client = null;
        if (c != null) {
          try {
            c.stop();
          } catch (RuntimeException e) {
            // stopping anyway
          }
        }
      }
    }

    private void loop() {
      int attempt = 0;
      int tries = 0;
      Instant since = null;
      while (!closed) {
        ConnectionLease lease;
        try {
          lease = openLease();
        } catch (ConnectionsFull e) {
          tries++;
          long wait = backoffMillis(attempt++);
          failed(
              "This server has no room for the SSH connection to "
                  + settings.server()
                  + ": "
                  + e.getMessage()
                  + " Trying again in "
                  + seconds(wait)
                  + " s.",
              "This server has no room for the SSH connection to "
                  + settings.server()
                  + (e.getMessage() != null && e.getMessage().contains("modcron.connections.threads")
                      ? " (modcron.connections.threads)"
                      : " (modcron.connections.memory)")
                  + ". Trying again in "
                  + seconds(wait)
                  + " s.");
          if (!pause(wait)) return;
          continue;
        }
        if (lease == null) return; // no node left
        long upSince = 0;
        try {
          if (since == null) since = Instant.now();
          Up now = connectOnce();
          upSince = System.nanoTime();
          tries = 0;
          since = null;
          synchronized (state) {
            up = now;
            down = null;
            state.notifyAll();
          }
          clearAlarms();
          // each node checks the key against its namespace at once, so the first connect's
          // fingerprint is in its log even before a message comes
          for (Link l : links) {
            try {
              l.check(now);
            } catch (NodeError | RuntimeException | com.modcron.node.WaitCancelled e) {
              // the node raised its alarm; a message to it is refused in the same words
            }
          }
          awaitDrop(now);
        } catch (Refused e) {
          tries++;
          long wait = backoffMillis(attempt++);
          String retry =
              " Trying again in "
                  + seconds(wait)
                  + " s"
                  + (tries > 1 ? " (" + tries + " tries since " + utc(since) + ")" : "")
                  + ".";
          failed(e.getMessage() + retry, e.getMessage() + retry);
          closeLease(lease);
          if (!pause(wait)) return;
          continue;
        } catch (InterruptedException e) {
          closeLease(lease);
          return;
        }
        closeLease(lease);
        if (closed) return;
        // dropped: at once if it stayed up a while, else at the growing wait
        long stayed = (System.nanoTime() - upSince) / 1_000_000;
        if (stayed >= STABLE_SECONDS * unitMillis) {
          attempt = 0;
          continue;
        }
        long wait = backoffMillis(attempt++);
        if (!pause(wait)) return;
      }
    }

    /** Waits until the SSH connection drops, the node side drops it, or the last node leaves. */
    private void awaitDrop(Up now) throws InterruptedException {
      synchronized (state) {
        while (!closed && up == now && now.session.isOpen()) {
          state.wait(Math.max(50, unitMillis));
        }
        if (up == now) up = null;
        state.notifyAll();
      }
      closeQuietly(now.session);
    }

    /** A connection attempt failed: said to a message meanwhile and as every node's alarm. */
    private void failed(String forMessages, String alarm) {
      String text = alarmText(alarm);
      synchronized (state) {
        down = forMessages;
        alarmText = text;
        state.notifyAll();
      }
      for (Link l : links) safely(() -> l.side.alarm(text));
    }

    private void clearAlarms() {
      synchronized (state) {
        alarmText = null;
      }
      for (Link l : links) safely(l.side::clearAlarm);
    }

    /** Waits the back-off, or less if woken (forget-host-key) or closed; false when closed. */
    private boolean pause(long millis) {
      long end = System.nanoTime() + millis * 1_000_000;
      synchronized (state) {
        while (!closed && !wakeNow) {
          long left = end - System.nanoTime();
          if (left <= 0) break;
          try {
            state.wait(Math.max(1, left / 1_000_000));
          } catch (InterruptedException e) {
            return false;
          }
        }
        wakeNow = false;
        if (!closed) down = null; // trying again: a message waits for this attempt
      }
      return !closed;
    }

    /** Its place in the server's connections share, opened through a node that uses it. */
    private ConnectionLease openLease() {
      ConnectionsFull refused = null;
      for (Link l : links) {
        try {
          return l.side.open(settings.need());
        } catch (ConnectionsFull e) {
          refused = e;
          break; // the server's answer, whichever node asks
        } catch (UnsupportedOperationException e) {
          return NO_LEASE; // a host without the connections share: nothing to take
        } catch (RuntimeException | com.modcron.node.WaitCancelled e) {
          // this node has stopped; ask the next
        }
      }
      if (refused != null) throw refused;
      return links.isEmpty() ? null : NO_LEASE;
    }

    private static final ConnectionLease NO_LEASE =
        new ConnectionLease() {
          @Override
          public boolean take(long bytes) {
            return true;
          }

          @Override
          public void give(long bytes) {}

          @Override
          public void close() {}
        };

    private static void closeLease(ConnectionLease l) {
      try {
        l.close();
      } catch (RuntimeException e) {
        // given back anyway
      }
    }

    /** An attempt that failed, in words for the nodes: never a secret. */
    static final class Refused extends Exception {
      private static final long serialVersionUID = 1L;

      Refused(String words) {
        super(words, null, false, false);
      }
    }

    private Up connectOnce() throws Refused, InterruptedException {
      if (settings.host().isEmpty()) throw new Refused("The SSH service has no Host.");
      if (settings.user().isEmpty()) throw new Refused("The SSH service has no User.");
      List<KeyPair> keys = List.of();
      if (settings.generatedKey()) {
        keys = generatedKey();
      } else if (!SshService.blank(settings.privateKey())) {
        try {
          keys = PrivateKeys.load(settings.privateKey(), settings.passphrase());
        } catch (PrivateKeys.Unreadable e) {
          throw new Refused(e.getMessage() + " (SSH service for " + settings.address() + ")");
        }
      }
      boolean password = settings.password() != null && !settings.password().isEmpty();
      if (keys.isEmpty() && !password) {
        throw new Refused(
            "The SSH service for "
                + settings.address()
                + " gives neither a Private key nor a Password: set one of them, or use a key"
                + " Modcron generates.");
      }
      SshClient c = client();
      ClientSession session = null;
      try {
        try {
          session =
              c.connect(settings.user(), settings.host(), settings.port())
                  .verify(connectTimeout)
                  .getSession();
        } catch (IOException e) {
          throw new Refused(
              "Could not connect to " + settings.server() + ": " + Words.ofConnect(e, connectTimeout));
        }
        for (KeyPair k : keys) session.addPublicKeyIdentity(k);
        if (password) session.addPasswordIdentity(settings.password());
        try {
          session.auth().verify(authTimeout);
        } catch (IOException e) {
          String refusal = hostKeyRefusal;
          if (refusal != null) throw new Refused(refusal);
          if (!session.isOpen() && Words.isKeyExchange(e)) {
            throw new Refused(
                "Could not agree on encryption with "
                    + settings.server()
                    + ": "
                    + Words.ofConnect(e, authTimeout));
          }
          if (session.isOpen() || Words.isAuth(e)) {
            throw new Refused(
                "The SSH server "
                    + settings.server()
                    + " refused the sign-in as "
                    + settings.user()
                    + " (tried "
                    + (keys.isEmpty() ? "" : settings.generatedKey() ? "the generated key" : "the private key")
                    + (!keys.isEmpty() && password ? ", then " : "")
                    + (password ? "the password" : "")
                    + ").");
          }
          throw new Refused(
              "Lost the connection to "
                  + settings.server()
                  + " while signing in: "
                  + Words.ofConnect(e, authTimeout));
        }
        PublicKey serverKey = session.getServerKey();
        long g;
        synchronized (state) {
          g = ++generation;
        }
        Up now = new Up(session, g, serverKey);
        session = null; // kept
        return now;
      } finally {
        if (session != null) closeQuietly(session);
      }
    }

    /** The key Modcron generated for the service, read at each attempt (replace-key changes it). */
    private List<KeyPair> generatedKey() throws Refused {
      KeyPair k = null;
      NodeError refused = null;
      for (Link l : links) {
        try {
          k = l.side.generatedKey();
          refused = null;
          break;
        } catch (NodeError e) {
          refused = e;
        } catch (RuntimeException | com.modcron.node.WaitCancelled e) {
          // this node has stopped; ask the next
        }
      }
      if (refused != null) throw new Refused(refused.getMessage());
      if (k == null) {
        throw new Refused(
            "No key yet: generate one. In Operate, right-click an SSH node of service '"
                + settings.service()
                + "' › Generate key, then add the public key it writes to the node log to the"
                + " server's authorized_keys.");
      }
      return List.of(k);
    }

    /** The client of this connection, made at the first attempt and kept until it closes. */
    private SshClient client() {
      SshClient c = client;
      if (c != null) return c;
      c = SshClient.setUpDefaultClient();
      // nothing of this machine's own SSH set-up is used: no ~/.ssh/config, no ~/.ssh/id_* keys
      c.setHostConfigEntryResolver(HostConfigEntryResolver.EMPTY);
      c.setKeyIdentityProvider(KeyIdentityProvider.EMPTY_KEYS_PROVIDER);
      c.setServerKeyVerifier((session, address, key) -> verify(key));
      CoreModuleProperties.NIO_WORKERS.set(c, 1);
      CoreModuleProperties.IDLE_TIMEOUT.set(c, Duration.ZERO);
      CoreModuleProperties.HEARTBEAT_NO_REPLY_MAX.set(c, 3);
      c.setSessionHeartbeat(SessionHeartbeatController.HeartbeatType.IGNORE, heartbeat);
      c.start();
      client = c;
      return c;
    }
  }

  static void closeQuietly(ClientSession s) {
    try {
      s.close(true);
    } catch (RuntimeException e) {
      // closing anyway
    }
  }

  /** 1, 2, 4 … 60 seconds, each 20 % earlier or later at random. */
  static long backoffMillis(int attempt) {
    long base = Math.min(MAX_BACKOFF_SECONDS, 1L << Math.min(attempt, 20)) * unitMillis;
    return Math.max(1, Math.round(base * jitter.getAsDouble()));
  }

  private static long seconds(long millis) {
    return Math.max(1, Math.round(millis / 1000.0));
  }

  /** An alarm's text: at most 200 characters, cut on the end. */
  static String alarmText(String text) {
    String t = text.strip();
    return t.length() <= 200 ? t : t.substring(0, 199) + "\u2026";
  }

  /**
   * Tells one node, whatever its state: a node the engine has replaced (reset, crash, stop) refuses
   * with {@code WaitCancelled}, an Error, which must never end the SSH connection the others use.
   */
  static void safely(Runnable r) {
    try {
      r.run();
    } catch (RuntimeException | com.modcron.node.WaitCancelled e) {
      // a node that has stopped; the others go on
    }
  }

  /**
   * A secret made when this plugin is loaded, for {@link #keyed}: connection keys need only be
   * stable while the plugin runs, so they can be keyed with it.
   */
  private static final byte[] KEY_SALT = new byte[32];

  static {
    new java.security.SecureRandom().nextBytes(KEY_SALT);
  }

  /**
   * An HMAC-SHA256 of the parts with {@link #KEY_SALT}, in hex: what tells SSH connections apart
   * without being a hash of their secrets anyone could test a guessed password against, should
   * the key ever be seen. Each part is length-prefixed, so no two lists of parts give one text.
   */
  static String keyed(String... parts) {
    try {
      javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
      mac.init(new javax.crypto.spec.SecretKeySpec(KEY_SALT, "HmacSHA256"));
      for (String p : parts) {
        byte[] b = (p == null ? "\u0000null" : p).getBytes(StandardCharsets.UTF_8);
        mac.update(java.nio.ByteBuffer.allocate(4).putInt(b.length).array());
        mac.update(b);
      }
      return HexFormat.of().formatHex(mac.doFinal());
    } catch (java.security.GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  static String sha256(String s) {
    try {
      byte[] d =
          MessageDigest.getInstance("SHA-256")
              .digest((s == null ? "" : s).getBytes(StandardCharsets.UTF_8));
      return HexFormat.of().formatHex(d);
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  static String utc(Instant at) {
    return DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneOffset.UTC).format(at) + " UTC";
  }
}
