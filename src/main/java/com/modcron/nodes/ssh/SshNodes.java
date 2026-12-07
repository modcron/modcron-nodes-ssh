// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.ConnectionLease;
import com.modcron.node.ConnectionNeed;
import com.modcron.node.DraftView;
import com.modcron.node.NodeError;
import com.modcron.node.NodeHost;
import com.modcron.node.NotWhenSimulating;
import com.modcron.node.OwnSecrets;
import com.modcron.node.Problem;
import com.modcron.node.ServiceView;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

/**
 * What SSH Command and SFTP share: the SSH connection a node holds while it runs, its namespace's
 * remembered host keys, and the draft checks of the service and of text a message may decide.
 */
final class SshNodes {
  private SshNodes() {}

  /** The service of a node's config as connection settings, or null if it is not usable now. */
  static SshConnections.Settings settingsOf(ServiceView services, String service) {
    if (service == null || service.isBlank()) return null;
    SshService s;
    try {
      s = services.service(service, SshService.class);
    } catch (RuntimeException e) {
      return null;
    }
    return s == null ? null : SshConnections.Settings.of(s, service, null);
  }

  /** The one SSH connection a node of this config holds: its place in the server's share. */
  static List<ConnectionNeed> needs(ServiceView services, String service) {
    SshConnections.Settings s = settingsOf(services, service);
    return s == null ? List.of() : List.of(s.need());
  }

  /**
   * A running node's hold on its SSH connection, or the simulated stand-in: a test run (simulate)
   * opens nothing and sends nothing.
   */
  static final class Held implements AutoCloseable {
    final SshConnections.Settings settings;
    final boolean simulated;
    private final SshConnections.Link link;
    private final Path folder;
    private final NodeError noFolder;
    private final NodeHost<?> host;
    private final String service;

    private Held(
        NodeHost<?> host,
        String service,
        SshConnections.Settings settings,
        boolean simulated,
        Path folder,
        NodeError noFolder) {
      this.host = host;
      this.service = service;
      this.settings = settings;
      this.simulated = simulated;
      this.folder = folder;
      this.noFolder = noFolder;
      this.link = simulated ? null : SshConnections.attach(settings, side());
    }

    /**
     * Takes the node's SSH connection: in a test run ({@code host.simulating()}), nothing. A
     * server that keeps no plugin data runs the node for real, and it says what it cannot do
     * without the folder (remember host keys).
     */
    static Held start(NodeHost<?> host, String service) throws NodeError {
      boolean simulated = host.simulating();
      Path folder = null;
      NodeError noFolder = null;
      try {
        folder = host.pluginData();
      } catch (NotWhenSimulating e) {
        noFolder = e; // a test run: nothing is connected, nothing remembered
      } catch (NodeError e) {
        noFolder = e;
      }
      SshService s = host.service(service, SshService.class);
      if (s == null) throw new NodeError("Choose an SSH server service.");
      return new Held(
          host,
          service,
          SshConnections.Settings.of(s, service, host.node().namespaceId()),
          simulated,
          folder,
          noFolder);
    }

    /** The SSH connection, once it is up and its host key trusted here; see {@link SshConnections.Link#session}. */
    org.apache.sshd.client.session.ClientSession session() throws NodeError {
      return link.session(SshConnections.firstConnectWait);
    }

    /** The connection broke before anything was sent: made again now, once. */
    org.apache.sshd.client.session.ClientSession reconnect(
        org.apache.sshd.client.session.ClientSession broken) throws NodeError {
      return link.reconnect(broken, SshConnections.firstConnectWait);
    }

    /** The control action forget-host-key: this namespace forgets the server's remembered key. */
    void forgetHostKey() {
      if (simulated) return;
      if (folder == null) {
        host.log()
            .warn(
                "Nothing to forget: this server keeps no plugin data, so no host key is"
                    + " remembered.");
        return;
      }
      try {
        boolean was = HostKeys.Store.in(folder).forget(settings.serverId());
        host.log()
            .info(
                was
                    ? "Forgot the remembered host key of "
                        + settings.server()
                        + "; the key it shows at the next connect is remembered."
                    : "No host key of " + settings.server() + " was remembered; nothing to forget.");
      } catch (IOException e) {
        host.log().warn("Could not forget the host key of " + settings.server() + ": " + e.getMessage());
        return;
      }
      SshConnections.tryAgainNow(settings);
    }

    /** The control action generate-key (or replace-key): a new Ed25519 key for the service. */
    void generateKey(boolean replace) {
      if (simulated) return;
      String line;
      try {
        OwnSecrets space = host.ownSecrets(service);
        if (!replace && GeneratedKeys.load(space, folder, service) != null) {
          refuse(
              "Service '"
                  + service
                  + "' has a generated key already; in Operate, right-click the node ›"
                  + " Replace key to make a new one.");
        }
        String text = GeneratedKeys.newKeyText(service);
        space.put(GeneratedKeys.NAME, text);
        GeneratedKeys.deleteOld(folder, service);
        line = GeneratedKeys.publicLine(GeneratedKeys.parse(text, service), service);
      } catch (NodeError e) {
        refuse("Could not keep a generated key for service '" + service + "': " + e.getMessage());
        return;
      }
      host.log()
          .info(
              (replace ? "Replaced the key" : "Generated a key")
                  + " for service '"
                  + service
                  + "'. Add this public key to the server's authorized_keys"
                  + (replace ? " (and remove the old one)" : "")
                  + ": "
                  + line
                  + (settings.generatedKey()
                      ? ""
                      : " The service does not use it yet: turn on Use a key Modcron generates."));
      if (settings.generatedKey()) SshConnections.tryAgainNow(settings);
      else SshConnections.safely(host::clearAlarm);
    }

    /** A refused key action: said in the node log and as the node's alarm, and to the caller. */
    private void refuse(String words) {
      host.log().warn(words);
      SshConnections.safely(() -> host.alarm(SshConnections.alarmText(words)));
      throw new IllegalStateException(words);
    }

    /**
     * The control action show-public-key: the public key line, in the node log. Called with a
     * whole-server key, it also moves a server service's key that version 0.1 kept in a file.
     */
    void showPublicKey() {
      if (simulated) return;
      GeneratedKeys.Found found;
      String line = null;
      try {
        found = GeneratedKeys.load(host.ownSecrets(service), folder, service);
        if (found != null) line = GeneratedKeys.publicLine(GeneratedKeys.parse(found.text(), service), service);
      } catch (NodeError e) {
        host.log().warn(e.getMessage());
        return;
      }
      if (found != null && found.note() != null) host.log().warn(found.note());
      host.log()
          .info(
              line == null
                  ? "Service '"
                      + service
                      + "' has no generated key; in Operate, right-click the node › Generate key"
                      + " to make one."
                  : "The public key of service '" + service + "': " + line);
    }

    /** Whether the note about a key not yet moved was written (once per node). */
    private volatile boolean noted;

    /** The service's generated key, for the SSH connection; see {@link GeneratedKeys#load}. */
    private java.security.KeyPair loadGeneratedKey() throws NodeError {
      GeneratedKeys.Found found = GeneratedKeys.load(host.ownSecrets(service), folder, service);
      if (found == null) return null;
      if (found.note() != null && !noted) {
        noted = true;
        SshConnections.safely(() -> host.log().warn(found.note()));
      }
      return GeneratedKeys.parse(found.text(), service);
    }

    private SshConnections.NodeSide side() {
      return new SshConnections.NodeSide() {
        @Override
        public ConnectionLease open(ConnectionNeed need) {
          return host.connections().open(need);
        }

        @Override
        public HostKeys.Store store() throws NodeError {
          if (folder == null) throw noFolder;
          return HostKeys.Store.in(folder);
        }

        @Override
        public java.security.KeyPair generatedKey() throws NodeError {
          return loadGeneratedKey();
        }

        @Override
        public void info(String line) {
          host.log().info(line);
        }

        @Override
        public void warn(String line) {
          host.log().warn(line);
        }

        @Override
        public void alarm(String text) {
          host.alarm(text);
        }

        @Override
        public void clearAlarm() {
          host.clearAlarm();
        }
      };
    }

    @Override
    public void close() {
      if (link != null) link.close();
    }
  }

  /** The draft check of a service field. */
  static void checkService(String service, List<Problem> problems) {
    if (service == null || service.isBlank()) {
      problems.add(Problem.error("service", "Choose an SSH server service."));
    }
  }

  /**
   * Warns when text a message fills in decides what happens on the server and a trigger upstream
   * takes input from outside the server.
   */
  static void warnOutsideInput(
      String field, String text, String service, String what, DraftView draft, List<Problem> problems) {
    if (draft == null || text == null || !text.contains("{{")) return;
    List<String> callers = draft.outsideInputTriggersUpstream();
    if (callers.isEmpty()) return;
    problems.add(
        Problem.warning(
            field,
            "A message decides "
                + what
                + " on the SSH server of service '"
                + (service == null ? "" : service)
                + "': its "
                + field
                + " is filled in from the message, and "
                + String.join(" or ", callers)
                + " takes messages from outside this server. Anyone who can send to "
                + (callers.size() == 1 ? "it" : "them")
                + " chooses it: use a fixed value, or check the message before this node."));
  }

  /** The draft check of a time limit in seconds. */
  static void checkSeconds(String field, Integer value, int max, List<Problem> problems) {
    if (value != null && (value < 1 || value > max)) {
      problems.add(Problem.error(field, "The time limit is 1 to " + max + " seconds."));
    }
  }
}
