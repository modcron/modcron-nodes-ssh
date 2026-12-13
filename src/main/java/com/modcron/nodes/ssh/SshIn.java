// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.ConnectionNeed;
import com.modcron.node.ActionLevel;
import com.modcron.node.ControlAction;
import com.modcron.node.DraftView;
import com.modcron.node.Fact;
import com.modcron.node.Facts;
import com.modcron.node.Field;
import com.modcron.node.FieldKind;
import com.modcron.node.HeldCaller;
import com.modcron.node.Message;
import com.modcron.node.NodeError;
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
import java.util.UUID;
import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import tools.jackson.databind.node.ObjectNode;

/**
 * Listens for SSH commands: {@code ssh -p <port> user@host '<command>'} starts a flow, and the
 * client waits for its answer (output and exit code): a message at this node's reply connector, or
 * the deadline. The engine holds the caller and keeps the deadline ({@link TriggerHost#emitHeld}).
 */
@NodeType(
    id = "ssh-in",
    name = "SSH In",
    description =
        "Listens for SSH commands on a socket: ssh -p <port> user@host '<command>' starts a flow with"
            + " {command, user, keyFingerprint, stdin} as the payload, and the client waits for the"
            + " flow to answer it: a message sent to this node's reply connector (any node may"
            + " connect to it) gives the client its standard output, standard error and exit code"
            + " (see the Answer settings). Without an answer by the deadline the client gets exit"
            + " code 124. The output done says how each command ended; its status is the exit code"
            + " sent. Nothing runs on this server: the flow decides what a command means. A trigger"
            + " has no error output."
            + SftpIn.ACTIONS,
    category = "triggers",
    icon = "terminal",
    takesOutsideInput = true,
    replyConnector = true)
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
                      + " held in the server's working memory; a large input that cannot have room"
                      + " yet waits for it, up to the deadline.")
          Integer largestInputKib,
      @Field(
              label = "Deadline (seconds)",
              defaultValue = "60",
              help =
                  "How long the client waits for the flow's answer, 1 to 3600 seconds. Past it the"
                      + " client gets exit code 124 and \"No answer from the flow in time\".")
          Integer deadlineSeconds,
      @Field(
              label = "Answer: standard output",
              kind = FieldKind.PATH,
              defaultValue = "\"payload.stdout\"",
              help = SshAnswer.STDOUT_HELP)
          String stdout,
      @Field(
              label = "Answer: standard error",
              kind = FieldKind.PATH,
              defaultValue = "\"payload.stderr\"",
              help = SshAnswer.STDERR_HELP)
          String stderr,
      @Field(
              label = "Answer: exit code",
              defaultValue = "0",
              help = SshAnswer.EXIT_CODE_HELP)
          Integer exitCode,
      @Field(
              label = "Answer: exit code path",
              kind = FieldKind.PATH,
              help = SshAnswer.EXIT_CODE_PATH_HELP)
          String exitCodePath) {

    /** Answered by the payload's stdout, stderr and exit code 0, as the settings' defaults. */
    public Config(
        String socket,
        String allowedKeys,
        Boolean alsoPassword,
        String user,
        String password,
        Integer mostSessions,
        Integer largestInputKib,
        Integer deadlineSeconds) {
      this(
          socket, allowedKeys, alsoPassword, user, password, mostSessions, largestInputKib,
          deadlineSeconds, null, null, null, null);
    }
  }

  static final String TIMED_OUT = "No answer from the flow in time\n";

  static final String GONE = "The flow can no longer answer this command. Try again in a moment.\n";

  static final String NOT_ANSWERABLE =
      "The flow could not make its answer: its exit code or output could not be read.\n";

  /**
   * The commands waiting for SSH Response, by session id, server-wide: SSH Response is kept for old
   * flows, and finds its command here. A command leaves it when it is answered or gone.
   */
  static final java.util.Map<String, Waiting> WAITING = new java.util.concurrent.ConcurrentHashMap<>();

  /** The commands waiting for their answer now, server-wide (for tests and the help's bound). */
  private static final java.util.concurrent.atomic.AtomicInteger OPEN =
      new java.util.concurrent.atomic.AtomicInteger();

  /** How many commands wait for their answer now, server-wide. */
  static int waitingNow() {
    return OPEN.get();
  }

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
            host, options, server ->
                server.setCommandFactory(
                    (channel, command) -> new In(host, command, limit, deadline, c)));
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
      level = ActionLevel.CONFIGURE,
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
    SshAnswer.check(c.stdout(), c.stderr(), c.exitCode(), c.exitCodePath(), problems);
    if (draft != null
        && !draft.replyConnected()
        && draft.downstreamHas(Fact.answersCaller()) == DraftView.Reach.NO) {
      problems.add(
          Problem.warning(
              null,
              "Nobody answers: clients get exit code 124 after "
                  + (c.deadlineSeconds() == null ? 60 : c.deadlineSeconds())
                  + " s. Wire the answer back to this node's reply connector."));
    }
    return problems;
  }

  @Override
  public Facts facts(Config c) {
    return Facts.of(Fact.holdsCaller()); // a client waits on every command
  }

  /** A command waiting for its answer: how to answer it, once. */
  static final class Waiting {
    final String namespaceId;
    private final OutputStream out;
    private final OutputStream err;
    private final ExitCallback exit;
    private boolean done;

    /** The session SSH Response finds this command by. */
    volatile String session;

    Waiting(String namespaceId, OutputStream out, OutputStream err, ExitCallback exit) {
      OPEN.incrementAndGet();
      this.namespaceId = namespaceId;
      this.out = out;
      this.err = err;
      this.exit = exit;
    }

    /**
     * Answers the client; false if it was answered or ended already. The answer's working memory
     * is given back once it is written (or at once, if it is not written).
     */
    boolean answer(SshAnswer a) {
      if (!answer(a.stdout(), a.stderr(), a.exitCode(), a::release)) {
        a.release();
        return false;
      }
      return true;
    }

    /** Whether the command was answered or ended. */
    synchronized boolean done() {
      return done;
    }

    /** Answers the client; false if it was answered or ended already. */
    boolean answer(byte[] stdout, byte[] stderr, int code) {
      return answer(stdout, stderr, code, () -> {});
    }

    private boolean answer(byte[] stdout, byte[] stderr, int code, Runnable written) {
      synchronized (this) {
        if (done) return false;
        done = true;
      }
      OPEN.decrementAndGet();
      forget();
      // Written on a thread of its own: a write waits while the client's window is full, and the
      // node that answers (or the engine's deadline) must not wait on a slow client. The thread ends
      // when the client has it all, or when its session closes (it left, or its idle limit).
      Thread.ofVirtual().name("ssh-in-answer").start(
              () -> {
                try {
                  write(stdout, stderr, code);
                } finally {
                  written.run();
                }
              });
      return true;
    }

    private void write(byte[] stdout, byte[] stderr, int code) {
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
    }

    /** The client left: nothing more is written to it. */
    void gone() {
      synchronized (this) {
        if (done) return;
        done = true;
      }
      OPEN.decrementAndGet();
      forget();
    }

    private void forget() {
      String id = session;
      if (id != null) WAITING.remove(id, this);
    }
  }

  /** One command: read its input, start a flow, and wait for the answer or the deadline. */
  final class In implements Command {
    private final TriggerHost<Config> host;
    private final String command;
    private final long limit;
    private final Duration deadline;
    private final Config config;
    private final String session = "ssh-" + UUID.randomUUID();
    private final String name = "ssh-in-" + session;
    private InputStream in;
    private OutputStream out;
    private OutputStream err;
    private ExitCallback exit;
    private volatile Thread reader;
    private volatile Waiting waiting;

    In(TriggerHost<Config> host, String command, long limit, Duration deadline, Config config) {
      this.host = host;
      this.command = command;
      this.limit = limit;
      this.deadline = deadline;
      this.config = config;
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
      w.session = session;
      waiting = w;
      reader =
          Thread.ofVirtual()
              .name(name)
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
      p.put("session", session); // for SSH Response in old flows: a new flow does not need it
      if (w.done()) return; // the client left while it sent its input: no flow is started
      WAITING.put(session, w);
      if (w.done()) WAITING.remove(session, w); // it left just now
      try {
        // The engine holds the caller and keeps the deadline: it calls the caller once, with a
        // message from the reply connector, at the deadline, or when the command cannot finish.
        host.emitHeld("out", host.newMessage(p), deadline, new Caller(w, config, host.memory()));
      } catch (TriggerDisabled e) { // Overloaded too: the flow is busy
        w.answer(new byte[0], "busy, try again: the flow cannot take this command now\n".getBytes(StandardCharsets.UTF_8), 75);
        return;
      } catch (RuntimeException e) {
        w.answer(new byte[0], "this command could not start a flow\n".getBytes(StandardCharsets.UTF_8), 1);
        return;
      }
      held.close(); // the message is the server's to count now; the engine waits for the answer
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
      Waiting w = waiting;
      if (w != null) w.gone();
      Thread t = reader;
      if (t != null) t.interrupt();
    }
  }

  /**
   * The caller held for the engine: it answers the command once, however it ends. Handing the
   * answer over writes it to the channel's window and returns; a client that reads slowly costs the
   * SSH session's own buffers, never the node that sends the reply.
   */
  static final class Caller implements HeldCaller {
    private final Waiting waiting;
    private final Config config;
    private final com.modcron.node.NodeMemory memory;

    /** What the client got when the reply could not be made into an answer. */
    private volatile Answered refused;

    Caller(Waiting waiting, Config config, com.modcron.node.NodeMemory memory) {
      this.memory = memory;
      this.waiting = waiting;
      this.config = config;
    }

    @Override
    public Answered answer(Message message) throws NodeError {
      if (waiting.done()) return Answered.earlier(); // the client left: nothing to build or write
      SshAnswer a;
      try {
        a = SshAnswer.from(
            message,
            config.stdout(),
            config.stderr(),
            config.exitCode(),
            config.exitCodePath(),
            memory);
      } catch (Overloaded e) {
        // No room for the answer's bytes now: nothing is held. The client is told in words, as
        // for its input; the message leaves by the error output with what holds the memory.
        Answered given = hand(SshAnswer.words(SshAnswer.NO_ROOM, 75));
        if (!given.answeredEarlier()) refused = given;
        throw new NodeError(
            "No room in working memory for the answer's output now, so the client got exit code"
                + " 75 (busy): "
                + Why.of(e));
      } catch (NodeError e) {
        // The client is told in words, without the value; the message leaves by the error output
        // with the reason.
        Answered given = hand(SshAnswer.words(NOT_ANSWERABLE, 1));
        if (!given.answeredEarlier()) refused = given;
        throw e;
      }
      return hand(a);
    }

    @Override
    public Answered timedOut() {
      return hand(SshAnswer.words(TIMED_OUT, 124));
    }

    @Override
    public Answered gone(String why) {
      Answered already = refused;
      if (already != null) return already; // the engine ends the exchange as gone after the refusal
      return hand(SshAnswer.words(GONE, 75));
    }

    private Answered hand(SshAnswer a) {
      return waiting.answer(a) ? new Answered(a.exitCode(), a.size()) : Answered.earlier();
    }
  }

  static final class TooLarge extends IOException {
    private static final long serialVersionUID = 1L;
  }
}
