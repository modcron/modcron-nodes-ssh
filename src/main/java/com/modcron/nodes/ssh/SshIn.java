// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.ConnectionNeed;
import com.modcron.node.ControlAction;
import com.modcron.node.DraftView;
import com.modcron.node.Field;
import com.modcron.node.FieldKind;
import com.modcron.node.NodeType;
import com.modcron.node.Problem;
import com.modcron.node.ServiceView;
import com.modcron.node.Overloaded;
import com.modcron.node.TriggerDisabled;
import com.modcron.node.TriggerHost;
import com.modcron.node.TriggerNode;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import tools.jackson.databind.node.ObjectNode;

/**
 * Listens for SSH commands: {@code ssh -p <port> user@host '<command>'} starts a flow, and the
 * client waits for SSH Response to answer it (its output and exit code), or for the deadline.
 */
@NodeType(
    id = "ssh-in",
    name = "SSH In",
    description =
        "Listens for SSH commands on a socket: ssh -p <port> user@host '<command>' starts a flow with"
            + " {command, user, keyFingerprint, stdin, session} as the payload, and the client waits"
            + " for SSH Response to answer it with output and an exit code. Without an answer by the"
            + " deadline it gets exit code 124. Nothing runs on this server: the flow decides what a"
            + " command means. A trigger has no error output."
            + SftpIn.ACTIONS,
    category = "triggers",
    icon = "terminal",
    takesOutsideInput = true)
public class SshIn implements TriggerNode<SshIn.Config> {

  /** The largest standard input, in KiB, whatever Largest input says. */
  static final int MAX_INPUT_KIB = 16 * 1024;

  /** How long a client's first byte of standard input is waited for before it counts as none. */
  static volatile Duration noInputAfter = Duration.ofSeconds(1);

  public record Config(
      @Field(
              label = "Socket",
              kind = FieldKind.SOCKET,
              protocol = "tcp",
              required = true,
              help = Listening.SOCKET_HELP)
          String socket,
      @Field(label = "Allowed public keys", kind = FieldKind.MULTILINE, help = Listening.KEYS_HELP)
          String allowedKeys,
      @Field(
              label = "Also allow a password",
              kind = FieldKind.BOOLEAN,
              defaultValue = "false",
              help = Listening.PASSWORD_SWITCH_HELP)
          Boolean alsoPassword,
      @Field(label = "User name", help = Listening.USER_HELP) String user,
      @Field(
              label = "Password",
              kind = FieldKind.SECRET,
              showWhen = "alsoPassword=true",
              help = Listening.PASSWORD_HELP)
          String password,
      @Field(label = "Most sessions", defaultValue = "4", help = Listening.SESSIONS_HELP) Integer mostSessions,
      @Field(
              label = "Largest input (KiB)",
              defaultValue = "1024",
              help =
                  "The most standard input a command may send, 1 to 16384 KiB; more is refused to"
                      + " the client. Input is read until the client closes it; a client that sends"
                      + " nothing within a second sends none (so ssh without -n does not hang). Input is"
                      + " held in the server's working memory; while a large input waits its turn, the"
                      + " server's working-memory refusal count rises (about one per second of"
                      + " waiting): that is the wait, not a fault.")
          Integer largestInputKib,
      @Field(
              label = "Deadline (seconds)",
              defaultValue = "60",
              help =
                  "How long the client waits for SSH Response, 1 to 3600 seconds. Past it the"
                      + " client gets exit code 124 and \"No answer from the flow in time\".")
          Integer deadlineSeconds) {}

  /** The commands waiting for SSH Response, by session id, server-wide. */
  static final Map<String, Waiting> WAITING = new ConcurrentHashMap<>();

  private volatile SshListener listener;
  private volatile TriggerHost<Config> hostForActions;

  @Override
  public void start(TriggerHost<Config> host) throws Exception {
    hostForActions = host;
    if (host.simulating()) return; // a test run opens no listener
    Config c = host.config();
    var options =
        Listening.options(host, c.socket(), c.allowedKeys(), c.alsoPassword(), c.user(), c.password(), c.mostSessions(), 0);
    long limit = (long) (c.largestInputKib() == null ? 1024 : c.largestInputKib()) << 10;
    Duration deadline = Duration.ofSeconds(c.deadlineSeconds() == null ? 60 : c.deadlineSeconds());
    listener =
        Listening.start(
            host, options, server -> server.setCommandFactory((channel, command) -> new In(host, command, limit, deadline)));
    host.log().info("Listening for SSH commands on " + c.socket() + ".");
  }

  @Override
  public void stop(TriggerHost<Config> host) {
    SshListener l = listener;
    listener = null;
    if (l != null) l.close();
  }

  /** Makes a new SSH host key for this node. */
  @ControlAction(
      value = "rotate-host-key",
      label = "Rotate host key",
      description =
          "Make a new SSH host key for this node, used from the next connection. Clients that"
              + " remembered the old one refuse the new one until they forget it.")
  public void rotateHostKey() {
    TriggerHost<Config> h = hostForActions;
    if (h != null) Listening.rotate(h, listener);
  }

  @Override
  public List<ConnectionNeed> connections(Config c, ServiceView services) {
    if (c.socket() == null || c.socket().isBlank()) return List.of();
    return SshListener.needs(c.socket(), Listening.sessions(c.mostSessions()), 0);
  }

  @Override
  public List<Problem> validate(Config c, DraftView draft) {
    List<Problem> problems = new ArrayList<>();
    Listening.check(
        c.socket(), c.allowedKeys(), c.alsoPassword(), c.user(), c.password(), c.mostSessions(), draft, "ssh-in", problems);
    if (c.largestInputKib() != null && (c.largestInputKib() < 1 || c.largestInputKib() > MAX_INPUT_KIB)) {
      problems.add(Problem.error("largestInputKib", "Largest input is 1 to 16384 KiB."));
    } else {
      Capacity.check(
          problems, draft, "largestInputKib", "Largest input",
          (long) (c.largestInputKib() == null ? 1024 : c.largestInputKib()) << 10);
    }
    SshNodes.checkSeconds("deadlineSeconds", c.deadlineSeconds(), 3600, problems);
    return problems;
  }

  /** A command waiting for its answer: how to answer it, once. */
  static final class Waiting {
    final String namespaceId;
    private final OutputStream out;
    private final OutputStream err;
    private final ExitCallback exit;
    private boolean done;

    Waiting(String namespaceId, OutputStream out, OutputStream err, ExitCallback exit) {
      this.namespaceId = namespaceId;
      this.out = out;
      this.err = err;
      this.exit = exit;
    }

    /** Answers the client; false if it was answered or ended already. */
    synchronized boolean answer(byte[] stdout, byte[] stderr, int code) {
      if (done) return false;
      done = true;
      try {
        if (stdout.length > 0) {
          out.write(stdout);
          out.flush();
        }
        if (stderr.length > 0) {
          err.write(stderr);
          err.flush();
        }
      } catch (IOException e) {
        // the client is gone; it gets nothing more
      }
      exit.onExit(code);
      return true;
    }

    synchronized void gone() {
      done = true;
    }
  }

  /** One command: read its input, start a flow, and wait for the answer or the deadline. */
  final class In implements Command {
    private final TriggerHost<Config> host;
    private final String command;
    private final long limit;
    private final Duration deadline;
    private final String session = "ssh-" + UUID.randomUUID();
    private InputStream in;
    private OutputStream out;
    private OutputStream err;
    private ExitCallback exit;
    private volatile Thread reader;

    In(TriggerHost<Config> host, String command, long limit, Duration deadline) {
      this.host = host;
      this.command = command;
      this.limit = limit;
      this.deadline = deadline;
    }

    @Override
    public void setInputStream(InputStream in) {
      this.in = in;
    }

    @Override
    public void setOutputStream(OutputStream out) {
      this.out = out;
    }

    @Override
    public void setErrorStream(OutputStream err) {
      this.err = err;
    }

    @Override
    public void setExitCallback(ExitCallback callback) {
      this.exit = callback;
    }

    @Override
    public void start(ChannelSession channel, Environment env) {
      var s = channel.getServerSession();
      String user = SshListener.user(s);
      String fp = SshListener.keyFingerprint(s);
      Waiting w = new Waiting(host.node().namespaceId(), out, err, exit);
      reader =
          Thread.ofVirtual()
              .name("ssh-in-" + session)
              .start(() -> run(w, user, fp));
    }

    private void run(Waiting w, String user, String fp) {
      // the input, each step counted before it is held; given back once the flow has the message
      try (HeldBytes held = new HeldBytes(host.memory(), SftpIn.waitForMemory)) {
        run(w, user, fp, held);
      }
    }

    private void run(Waiting w, String user, String fp, HeldBytes held) {
      String stdin;
      try {
        stdin = readInput(held);
      } catch (TooLarge e) {
        w.answer(new byte[0], ("input too large: " + (limit >> 10) + " KiB at most\n").getBytes(StandardCharsets.UTF_8), 1);
        return;
      } catch (Overloaded e) {
        w.answer(
            new byte[0],
            "busy, try again shortly: the server is short of working memory for this input now\n"
                .getBytes(StandardCharsets.UTF_8),
            75);
        return;
      } catch (IOException e) {
        w.gone();
        return;
      }
      ObjectNode p = host.json().objectNode();
      p.put("command", command);
      p.put("user", user);
      if (fp == null) p.putNull("keyFingerprint");
      else p.put("keyFingerprint", fp);
      if (stdin != null) p.put("stdin", stdin);
      p.put("session", session);
      WAITING.put(session, w);
      try {
        host.emit("out", host.newMessage(p));
      } catch (TriggerDisabled e) { // Overloaded too: the flow is busy
        WAITING.remove(session, w);
        w.answer(new byte[0], "busy, try again: the flow cannot take this command now\n".getBytes(StandardCharsets.UTF_8), 75);
        return;
      } catch (RuntimeException e) {
        WAITING.remove(session, w);
        w.answer(new byte[0], "this command could not start a flow\n".getBytes(StandardCharsets.UTF_8), 1);
        return;
      }
      held.close(); // the message is the server's to count now
      try {
        Thread.sleep(deadline);
      } catch (InterruptedException e) {
        return; // the client went away (destroy)
      }
      if (WAITING.remove(session, w)) {
        w.answer(new byte[0], "No answer from the flow in time\n".getBytes(StandardCharsets.UTF_8), 124);
      }
    }

    /**
     * The input: none if nothing came within a second, else all of it up to the limit, as text. The
     * bytes are held step by step on the lease ({@link HeldBytes}), and the one array and the text
     * made of them are counted before they are made.
     */
    private String readInput(HeldBytes got) throws IOException {
      long first = System.nanoTime() + noInputAfter.toNanos();
      byte[] buf = new byte[8192];
      int avail;
      while ((avail = in.available()) == 0) {
        if (System.nanoTime() > first) return null; // nothing sent: no input
        try {
          Thread.sleep(10);
        } catch (InterruptedException e) {
          throw new IOException("stopped");
        }
      }
      if (avail < 0) return null; // closed at once (ssh -n): no input
      int n;
      while ((n = in.read(buf)) >= 0) {
        if (got.size() + n > limit) throw new TooLarge();
        got.append(buf, 0, n);
      }
      byte[] all = got.toArray().bytes();
      got.hold(2L * all.length + 64); // the text: as long as the bytes, or twice that past Latin-1
      return new String(all, StandardCharsets.UTF_8);
    }

    @Override
    public void destroy(ChannelSession channel) {
      Waiting w = WAITING.remove(session);
      if (w != null) w.gone();
      Thread t = reader;
      if (t != null) t.interrupt();
    }
  }

  static final class TooLarge extends IOException {
    private static final long serialVersionUID = 1L;
  }
}
