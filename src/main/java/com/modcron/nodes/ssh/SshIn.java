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
    summary =
        "Starts a flow for each SSH command, or for each line you type in an interactive session, and"
            + " sends the flow's answer back to the client.",
    description =
        "Listens for SSH clients on a socket and starts a flow for what they send; the client waits"
            + " for the flow's answer, a message wired back to this node's reply connector (any node"
            + " may connect to it). Nothing runs on this server: the flow decides what a command or a"
            + " line means.\n"
            + "\n"
            + "## What it does\n"
            + "\n"
            + "- Commands mode (the default): `ssh -p <port> user@host '<command>'` starts a flow with"
            + " `{command, user, keyFingerprint, stdin}` as the payload. The answer gives the client"
            + " its standard output, standard error and exit code (see the Answer settings); without"
            + " an answer by the deadline the client gets exit code 124. `ssh` without a command"
            + " gets one line on how to give one, and exit code 2.\n"
            + "- Interactive mode: `ssh -p <port> user@host` opens a session. Each line you type"
            + " is one message, `{line, session, first, user, keyFingerprint}`, and its answer"
            + " is printed whole, then the prompt. `session` stays the same for the whole session,"
            + " for flows that keep something for each session by it; `first` is true for its first line."
            + " Commands keep working as in Commands mode.\n"
            + "\n"
            + "## Output\n"
            + "\n"
            + "- `out`: one message per command, or per line in a session.\n"
            + "- `done`: one message per finished command or line, its status the exit code sent. In"
            + " Interactive mode also one message when a session ends: `{session, user, lines,"
            + " reason}`, reason `ended` (Ctrl-D, `exit`, or the end of the input), `left` (the"
            + " client went away), `idle`, `flow` (the answer's Close when), `closed` (the action"
            + " Close sessions). To tell them apart: a session's end"
            + " has `session` and `reason`; a command's or a line's has `ended` and `status`.\n"
            + "\n"
            + "A trigger has no error output.\n"
            + "\n"
            + "## Sessions\n"
            + "\n"
            + "- One line at a time: what is typed while a line waits for its answer is kept, up to"
            + " 64 KB, and taken once the answer is printed. With a terminal more is left out, in"
            + " words; without one, reading waits for the answer, so piped input of any length is"
            + " taken whole.\n"
            + "- With a terminal the node handles the line itself: echo, backspace, Ctrl-C (drops the"
            + " line being typed, or stops waiting for the answer and shows the prompt), and Ctrl-D or"
            + " `exit` on an empty line to close. Without one (`echo hi | ssh -p <port> user@host`):"
            + " plain lines from standard input, answers to standard output, no greeting or prompt.\n"
            + "- The exit code is ignored in a session: a non-zero one prints standard error and the"
            + " session stays open. When the answer's Close when path is true, the answer is printed"
            + " and the session ends with its exit code.\n"
            + "- No answer by the deadline prints \"No answer from the flow in time\" and the prompt;"
            + " the session stays open.\n"
            + "\n"
            + "## Example: chat with an Agent\n"
            + "\n"
            + "- SSH In, Mode Interactive, → JS Function (Stores: `chats`):"
            + " `message.payload.messages = store('chats').get(message.payload.session) || [];"
            + " return message;`\n"
            + "- → Agent: Prompt `{{payload.line}}`, Messages path `payload.messages`, Result path"
            + " `payload.agent`.\n"
            + "- → JS Function (Stores: `chats`): `const p = message.payload;"
            + " store('chats').put(p.session, p.agent.messages, {forgetAfter: '1d'});"
            + " p.stdout = p.agent.answer + '\\n'; return message;`\n"
            + "- → this node's reply connector: the answer is printed, then the prompt.\n"
            + "- done → JS Function (Stores: `chats`): `if (message.payload.reason)"
            + " store('chats').delete(message.payload.session); return null;` deletes what the Agent"
            + " kept for that session when it ends (`forgetAfter` catches any left behind, such as a"
            + " session cut off by the node stopping).\n"
            + "- To end a session from the flow (on \"bye\", say), set `payload.close` to true.\n"
            + "\n"
            + "## Limits\n"
            + "\n"
            + "- A line is at most 64 KB; a longer one is not sent and the person is told so.\n"
            + "- Each session is charged its buffers with its connection: Most sessions bounds the"
            + " memory, and a refusal is in words, never an exit.\n"
            + "- A client is cut off at connect, without words, when the server has no room for"
            + " another connection (a limit of the server, not of this node); Most sessions at its"
            + " default keeps that from happening.\n"
            + "- 30 s to sign in. In Commands mode a connection closes after 5 minutes without traffic; a"
            + " session closes after its Idle limit without input, never while a line waits. A session"
            + " whose client stops reading an answer is closed after a few minutes.\n"
            + "\n"
            + "## Good to know\n"
            + "\n"
            + "- When the node stops (a deploy, Disable), the server closes its connections first: open"
            + " sessions are cut off without words, no message leaves by done for them, and the node"
            + " log says each ended. So a flow that keeps something per session also lets it be"
            + " forgotten (Forget after: `forgetAfter` in the example).\n"
            + "- No port forwarding, agent forwarding or X11, and nothing runs on this server.\n"
            + "- Its actions (in Operate, right-click the node): Rotate host key, a new SSH host key for"
            + " this node (clients that remembered the old one refuse the new one until they forget"
            + " it); Close sessions, which ends every open session with a line of words.",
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
      @Field(
              label = "Mode",
              kind = FieldKind.SELECT,
              options = {MODE_COMMANDS, MODE_INTERACTIVE},
              defaultValue = "\"" + MODE_COMMANDS + "\"",
              help =
                  "commands: each ssh command starts a flow and waits for its answer. interactive:"
                      + " ssh without a command opens a session, and each line you type starts a flow"
                      + " whose answer is printed before the next prompt; commands still work.")
          String mode,
      @Field(
              label = "Greeting",
              kind = FieldKind.MULTILINE,
              showWhen = "mode=" + MODE_INTERACTIVE,
              help = "Optional. Shown when a session opens with a terminal, before the first prompt.")
          String greeting,
      @Field(
              label = "Prompt",
              defaultValue = "\"> \"",
              showWhen = "mode=" + MODE_INTERACTIVE,
              help = "Shown before each line with a terminal, at most 200 characters.")
          String prompt,
      @Field(
              label = "Idle limit (minutes)",
              defaultValue = "15",
              showWhen = "mode=" + MODE_INTERACTIVE,
              help =
                  "A session with no input for this long is closed, 1 to 1440 minutes; never while a"
                      + " line waits for its answer.")
          Integer idleMinutes,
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
          String exitCodePath,
      @Field(
              label = "Answer: close when",
              kind = FieldKind.PATH,
              defaultValue = "\"payload.close\"",
              showWhen = "mode=" + MODE_INTERACTIVE,
              help = SshAnswer.CLOSE_WHEN_HELP)
          String closeWhen) {

    /** As saved before Interactive mode: Commands mode, the Answer settings as given. */
    public Config(
        String socket,
        String allowedKeys,
        Boolean alsoPassword,
        String user,
        String password,
        Integer mostSessions,
        Integer largestInputKib,
        Integer deadlineSeconds,
        String stdout,
        String stderr,
        Integer exitCode,
        String exitCodePath) {
      this(
          socket, allowedKeys, alsoPassword, user, password, null, null, null, null, mostSessions,
          largestInputKib, deadlineSeconds, stdout, stderr, exitCode, exitCodePath, null);
    }

    /** Whether clients may open a session. */
    boolean interactive() {
      return MODE_INTERACTIVE.equals(mode);
    }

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

  static final String MODE_COMMANDS = "commands";
  static final String MODE_INTERACTIVE = "interactive";
  static final String DEFAULT_PROMPT = "> ";
  static final int MOST_PROMPT_CHARS = 200;
  static final int MOST_GREETING_CHARS = 4000;
  static final int MOST_IDLE_MINUTES = 1440;

  static int idleMinutes(Config c) {
    return c.idleMinutes() == null ? 15 : c.idleMinutes();
  }

  static final String TIMED_OUT = "No answer from the flow in time\n";

  static final String GONE = "The flow can no longer answer this command. Try again in a moment.\n";

  static final String NOT_ANSWERABLE =
      "The flow could not make its answer: its exit code or output could not be read.\n";

  /** The commands waiting for their answer now, server-wide (for tests and the help's bound). */
  private static final java.util.concurrent.atomic.AtomicInteger OPEN =
      new java.util.concurrent.atomic.AtomicInteger();

  /** How many commands wait for their answer now, server-wide. */
  static int waitingNow() {
    return OPEN.get();
  }

  private volatile SshListener listener;
  private volatile TriggerHost<Config> hostForActions;

  /** The sessions open now on this node (Interactive mode). */
  private final java.util.Set<ShellSession> sessions = java.util.concurrent.ConcurrentHashMap.newKeySet();

  @Override
  public void start(TriggerHost<Config> host) throws Exception {
    hostForActions = host;
    if (host.simulating()) return; // a test run opens no listener
    Config c = host.config();
    boolean interactive = c.interactive();
    var options =
        Listening.options(
            host, c.socket(), c.allowedKeys(), c.alsoPassword(), c.user(), c.password(), c.mostSessions(), 0,
            interactive ? ShellSession.HELD_BYTES : 0);
    long limit = (long) (c.largestInputKib() == null ? 1024 : c.largestInputKib()) << 10;
    Duration deadline = Duration.ofSeconds(c.deadlineSeconds() == null ? 60 : c.deadlineSeconds());
    ShellSession.Node node = interactive ? sessionsOf(host, c, deadline) : null;
    listener =
        Listening.start(
            host, options, server -> {
              server.setCommandFactory((channel, command) -> new In(host, command, limit, deadline, c));
              if (!interactive) server.setShellFactory(channel -> new CommandsOnly(c.socket()));
              if (interactive) {
                server.setShellFactory(channel -> new ShellSession(node));
                server.setChannelFactories(TerminalChannel.factories(server.getChannelFactories()));
                // the connection's own idle limit only backs up the session's, which waits for answers
                org.apache.sshd.core.CoreModuleProperties.IDLE_TIMEOUT.set(
                    server,
                    ShellSession.idleUnit.multipliedBy(idleMinutes(c)).plus(deadline).plus(Duration.ofMinutes(1)));
              }
            });
    host.log()
        .info(
            (interactive ? "Listening for SSH sessions and commands on " : "Listening for SSH commands on ")
                + c.socket()
                + ".");
  }

  private ShellSession.Node sessionsOf(TriggerHost<Config> host, Config c, Duration deadline) {
    return new ShellSession.Node() {
      @Override
      public TriggerHost<Config> host() {
        return host;
      }

      @Override
      public Config config() {
        return c;
      }

      @Override
      public Duration deadline() {
        return deadline;
      }

      @Override
      public void opened(ShellSession s) {
        sessions.add(s);
      }

      @Override
      public void closed(ShellSession s) {
        sessions.remove(s);
      }
    };
  }

  /** How many sessions are open on this node now. */
  int sessionsOpen() {
    return sessions.size();
  }

  @Override
  public void stop(TriggerHost<Config> host) {
    // the server has closed the node's connections already: each session ends as its connection drops
    for (ShellSession s : sessions) s.stop();
    SshListener l = listener;
    listener = null;
    if (l != null) l.close();
  }

  /** Ends every open session, each with a line of words. */
  @ControlAction(
      value = "close-sessions",
      level = ActionLevel.OPERATE,
      label = "Close sessions",
      description =
          "End every open interactive session now; each client is told in a line of words. Commands"
              + " waiting for their answer are not affected.")
  public void closeSessions() {
    int n = sessions.size();
    for (ShellSession s : sessions) s.closeFromModcron();
    TriggerHost<Config> h = hostForActions;
    if (h != null) h.log().info("Closed " + n + (n == 1 ? " session." : " sessions."));
  }

  /** Makes a new SSH host key for this node. */
  @ControlAction(
      value = "rotate-host-key",
      level = ActionLevel.CREDENTIAL_UPKEEP,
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
    checkInteractive(c, problems);
    if (draft != null
        && !draft.replyConnected()
        && draft.downstreamHas(Fact.answersCaller()) == DraftView.Reach.NO) {
      int seconds = c.deadlineSeconds() == null ? 60 : c.deadlineSeconds();
      problems.add(
          Problem.warning(
              null,
              c.interactive()
                  ? "Nobody answers: every line typed in a session gets \"No answer from the flow in"
                      + " time\" after "
                      + seconds
                      + " s. Wire the answer back to this node's reply connector."
                  : "Nobody answers: clients get exit code 124 after "
                      + seconds
                      + " s. Wire the answer back to this node's reply connector."));
    }
    return problems;
  }

  /** The draft check of Mode and the Interactive settings. */
  private static void checkInteractive(Config c, List<Problem> problems) {
    if (c.mode() != null && !c.mode().isBlank() && !MODE_COMMANDS.equals(c.mode()) && !c.interactive()) {
      problems.add(Problem.error("mode", "Mode is commands or interactive."));
    }
    if (!c.interactive()) return;
    if (c.prompt() != null && c.prompt().length() > MOST_PROMPT_CHARS) {
      problems.add(Problem.error("prompt", "The prompt is at most " + MOST_PROMPT_CHARS + " characters."));
    }
    if (c.greeting() != null && c.greeting().length() > MOST_GREETING_CHARS) {
      problems.add(Problem.error("greeting", "The greeting is at most " + MOST_GREETING_CHARS + " characters."));
    }
    if (c.idleMinutes() != null && (c.idleMinutes() < 1 || c.idleMinutes() > MOST_IDLE_MINUTES)) {
      problems.add(Problem.error("idleMinutes", "Idle limit is 1 to " + MOST_IDLE_MINUTES + " minutes."));
    }
    if (c.closeWhen() != null && !c.closeWhen().isBlank()) Paths.checkPath("closeWhen", c.closeWhen(), problems);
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
    }
  }

  /**
   * A shell asked of SSH In in Commands mode (ssh with no command): one line saying how to give a
   * command, then the end with exit code {@link #EXIT_CODE}. No flow starts.
   */
  static final class CommandsOnly implements Command {
    static final int EXIT_CODE = 2;

    private final String socket;
    private OutputStream err;
    private ExitCallback exit;

    CommandsOnly(String socket) {
      this.socket = socket;
    }

    /** The line, with this node's port when its socket is one. */
    static String words(String socket) {
      String s = socket == null ? "" : socket.strip();
      String port = s.matches("\\d+/tcp") ? s.substring(0, s.indexOf('/')) : "<port>";
      return "This SSH In runs commands: give one, as in ssh -p "
          + port
          + " host 'your command'. Interactive mode (a prompt) is a setting of this node: set Mode"
          + " to interactive.";
    }

    @Override
    public void setInputStream(InputStream in) {}

    @Override
    public void setOutputStream(OutputStream out) {}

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
      // a terminal (ssh without -T) needs a carriage return to start the next line at its left
      boolean terminal = env != null && env.getEnv().get(Environment.ENV_TERM) != null; // a pty asked for
      try {
        err.write((words(socket) + (terminal ? "\r\n" : "\n")).getBytes(StandardCharsets.UTF_8));
        err.flush();
      } catch (IOException | RuntimeException e) {
        // the client left: the end is all there is to say
      }
      exit.onExit(EXIT_CODE, "commands only");
    }

    @Override
    public void destroy(ChannelSession channel) {}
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
      if (w.done()) return; // the client left while it sent its input: no flow is started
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

  /**
   * MINA's session channel, noting whether the client asked for a terminal (a pty): then the
   * session does the line handling itself.
   */
  static final class TerminalChannel extends org.apache.sshd.server.channel.ChannelSession {
    private volatile boolean terminal;

    boolean terminal() {
      return terminal;
    }

    @Override
    protected org.apache.sshd.common.channel.RequestHandler.Result handlePtyReqParsed(
        String term,
        int columns,
        int rows,
        int width,
        int height,
        java.util.Map<org.apache.sshd.common.channel.PtyMode, Integer> modes)
        throws IOException {
      terminal = true;
      return super.handlePtyReqParsed(term, columns, rows, width, height, modes);
    }

    /** These channel factories, with MINA's session channel replaced by this one. */
    static List<org.apache.sshd.common.channel.ChannelFactory> factories(
        List<? extends org.apache.sshd.common.channel.ChannelFactory> before) {
      List<org.apache.sshd.common.channel.ChannelFactory> after = new ArrayList<>();
      for (var f : before) {
        if (!"session".equals(f.getName())) {
          after.add(f);
          continue;
        }
        after.add(
            new org.apache.sshd.server.channel.ChannelSessionFactory() {
              @Override
              public org.apache.sshd.common.channel.Channel createChannel(
                  org.apache.sshd.common.session.Session session) {
                return new TerminalChannel();
              }
            });
      }
      return after;
    }
  }

  static final class TooLarge extends IOException {
    private static final long serialVersionUID = 1L;
  }
}
