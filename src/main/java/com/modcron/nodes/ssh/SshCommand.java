// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.ConnectionNeed;
import com.modcron.node.ActionLevel;
import com.modcron.node.ControlAction;
import com.modcron.node.DraftView;
import com.modcron.node.Field;
import com.modcron.node.FieldKind;
import com.modcron.node.MemoryEstimate;
import com.modcron.node.MemoryLease;
import com.modcron.node.Message;
import com.modcron.node.NodeError;
import com.modcron.node.NodeHost;
import com.modcron.node.NodeType;
import com.modcron.node.Outputs;
import com.modcron.node.Path;
import com.modcron.node.ProcessNode;
import com.modcron.node.Problem;
import com.modcron.node.ServiceView;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.apache.sshd.client.channel.ChannelExec;
import org.apache.sshd.client.session.ClientSession;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Runs one command on an SSH server for each message, and puts its exit code, output and duration
 * in the message. A command that may have reached the server is never sent again.
 */
@NodeType(
    id = "ssh-command",
    name = "SSH Command",
    description =
        "Runs a command on an SSH server and puts its exit code, standard output, standard error"
            + " and duration in the message. A command is never sent twice."
            + SshCommand.ACTIONS,
    category = "ssh",
    icon = "terminal-2",
    // a test run (simulate) sends nothing to the server: it says what would run or move
    simulateSafe = true)
public class SshCommand implements ProcessNode<SshCommand.Config> {

  /** Where the node types' control actions are, for their descriptions. */
  static final String ACTIONS =
      " Its actions (in Operate, right-click the node): Generate key, Replace key and"
          + " Show public key, for a key Modcron generates for the service; Forget host key, after"
          + " the server's key was changed on purpose.";

  /** The most output kept of each stream, in MiB. */
  static final int MAX_OUTPUT_MIB = 16;

  /** The longest time limit, in seconds (an hour). */
  static final int MAX_SECONDS = 3600;

  /** How many lines of standard error an error says. */
  static final int ERROR_LINES = 5;

  public record Config(
      @Field(
              label = "Service",
              kind = FieldKind.SERVICE,
              serviceType = "ssh",
              required = true,
              help = "The SSH server to run the command on, and how to sign in.")
          String service,
      @Field(
              label = "Command",
              kind = FieldKind.MULTILINE,
              templates = true,
              required = true,
              help =
                  "The command, as you would type it after ssh user@host. It runs in the"
                      + " account's login shell. {{path}} puts in a value from the message, such"
                      + " as {{payload.command}}: then the message decides what runs, so only do"
                      + " that when you trust where the message comes from.")
          String command,
      @Field(
              label = "Standard input",
              kind = FieldKind.PATH,
              help =
                  "Optional. A path in the message whose value is given to the command as its"
                      + " standard input: text as it is (in the Encoding), anything else as its"
                      + " JSON text. Empty gives none (the command reads end of input at once).")
          String stdinPath,
      @Field(
              label = "Time limit (seconds)",
              defaultValue = "60",
              help =
                  "How long the command may run, 1 to 3600 seconds. When it passes, the SSH"
                      + " channel is closed and the message goes to the error output; the"
                      + " command may still be running on the server. Keep it under the node's"
                      + " time limit per message (10 minutes unless the server sets another).")
          Integer timeLimitSeconds,
      @Field(
              label = "Result path",
              kind = FieldKind.PATH,
              defaultValue = "\"payload\"",
              help =
                  "Where the result goes: {exitCode, stdout, stderr, stdoutCut, stderrCut,"
                      + " durationMs}.")
          String resultPath,
      @Field(
              label = "Encoding",
              defaultValue = "\"UTF-8\"",
              help = "The character set of the command's output and of text given as input.")
          String encoding,
      @Field(
              label = "Output cap (MiB)",
              defaultValue = "1",
              help =
                  "The most of standard output, and of standard error, that is kept: 1 to 16"
                      + " MiB. Past it the text is cut and stdoutCut or stderrCut is true; the"
                      + " command is not stopped. The node reserves this much working memory"
                      + " before it runs the command.")
          Integer outputCapMib,
      @Field(
              label = "Non-zero exit is an error",
              kind = FieldKind.BOOLEAN,
              defaultValue = "false",
              help =
                  "Off: any exit code is an ordinary result. On: an exit code other than 0 sends"
                      + " the message, with its result, to the error output, with the code and"
                      + " the last lines of standard error.")
          Boolean nonZeroIsError) {}

  private volatile SshNodes.Held held;

  @Override
  public void start(NodeHost<Config> host) throws NodeError {
    held = SshNodes.Held.start(host, host.config().service());
  }

  @Override
  public void stop(NodeHost<Config> host) {
    SshNodes.Held h = held;
    held = null;
    if (h != null) h.close();
  }

  /** Forgets the SSH server's remembered host key in this namespace; the next connect remembers anew. */
  @ControlAction(
      value = "forget-host-key",
      level = ActionLevel.CREDENTIAL_UPKEEP,
      label = "Forget host key",
      description =
          "Forget the host key remembered for this node's SSH server in this namespace. Use it"
              + " after the server's key was changed on purpose; the key it shows at the next"
              + " connect is remembered.")
  public void forgetHostKey() {
    SshNodes.Held h = held;
    if (h != null) h.forgetHostKey();
  }

  /** Generates an Ed25519 sign-in key for the node's service; refused if it has one. */
  @ControlAction(
      value = "generate-key",
      level = ActionLevel.CREDENTIAL_UPKEEP,
      label = "Generate key",
      description =
          "Generate an Ed25519 sign-in key for this node's SSH service (refused if it has one) and"
              + " write its public key to the node log, to add to the server's authorized_keys.")
  public void generateKey() {
    SshNodes.Held h = held;
    if (h != null) h.generateKey(false);
  }

  /** Replaces the generated key of the node's service with a new one. */
  @ControlAction(
      value = "replace-key",
      level = ActionLevel.CREDENTIAL_UPKEEP,
      label = "Replace key",
      description =
          "Replace the generated key of this node's SSH service with a new one and write its"
              + " public key to the node log. The old key no longer signs in from the next SSH"
              + " connection; remove it from the server's authorized_keys.")
  public void replaceKey() {
    SshNodes.Held h = held;
    if (h != null) h.generateKey(true);
  }

  /** Writes the public key of the service's generated key to the node log. */
  @ControlAction(
      value = "show-public-key",
      label = "Show public key",
      description = "Write the public key of this node's SSH service's generated key to the node log.")
  public void showPublicKey() {
    SshNodes.Held h = held;
    if (h != null) h.showPublicKey();
  }

  @Override
  public List<ConnectionNeed> connections(Config c, ServiceView services) {
    return SshNodes.needs(services, c.service());
  }

  @Override
  public Outputs onMessage(Message in, NodeHost<Config> host) throws NodeError {
    Config c = host.config();
    SshNodes.Held h = held;
    if (h == null) throw new NodeError("The node is not running.");
    String command;
    try {
      command = Path.render(c.command(), in);
    } catch (IllegalArgumentException e) {
      throw new NodeError("Bad template in Command: " + Why.of(e), e);
    }
    if (command == null || command.isBlank()) {
      throw new NodeError("The command is empty once the message is filled in.");
    }
    Charset charset = charset(c.encoding());
    byte[] stdin = stdin(c, in, charset);
    String resultPath = blank(c.resultPath()) ? "payload" : c.resultPath();
    if (h.simulated) {
      return simulated(in, host, h, command, stdin, resultPath);
    }
    long cap = (long) cap(c) << 20;
    int seconds = c.timeLimitSeconds() == null ? 60 : c.timeLimitSeconds();
    // working memory for both streams at their cap, kept as bytes and as text, asked for before
    // anything is sent: a refusal here costs nothing on the server
    MemoryLease lease =
        host.memory().reserve(2 * (MemoryEstimate.bytes(cap) + MemoryEstimate.text(cap)));
    Capped out = new Capped(cap);
    Capped err = new Capped(cap);
    // a refusal from here until the channel is open leaves the lease to the engine, which gives a
    // handler's leases back when it returns
    ClientSession session = h.session();
    ChannelExec channel;
    try {
      channel = session.createExecChannel(command);
    } catch (IOException e) {
      // the connection broke before the command was sent: made again once, then sent there
      session = h.reconnect(session);
      try {
        channel = session.createExecChannel(command);
      } catch (IOException again) {
        lease.close();
        throw new NodeError(
            "Could not open a channel on the SSH connection to "
                + h.settings.server()
                + "; the command was not sent.",
            again);
      }
    }
    long started = System.nanoTime();
    // from here on the command may reach the server: it is never sent again
    try {
      channel.setOut(out);
      channel.setErr(err);
      channel.setRedirectErrorStream(false);
      java.util.concurrent.CountDownLatch closed = new java.util.concurrent.CountDownLatch(1);
      channel.addCloseFutureListener(f -> closed.countDown());
      try {
        channel.open().verify(Duration.ofSeconds(Math.min(seconds, 30)));
      } catch (IOException e) {
        throw new NodeError(
            "The SSH server "
                + h.settings.server()
                + " did not start the command ("
                + Words.ofConnect(e, Duration.ofSeconds(Math.min(seconds, 30)))
                + "). It is not sent again: it may or may not have run.",
            e);
      }
      feed(channel, stdin);
      long limitMillis = (long) seconds * 1000L;
      long left = limitMillis - (System.nanoTime() - started) / 1_000_000;
      // this wait ends on an interrupt (a stop or reset of the node); the channel's own waitFor
      // ignores interrupts
      boolean ended;
      try {
        ended = closed.await(Math.max(1, left), java.util.concurrent.TimeUnit.MILLISECONDS);
      } catch (InterruptedException e) {
        channel.close(true);
        Thread.currentThread().interrupt();
        throw new NodeError(
            "Stopped while the command ran on "
                + h.settings.server()
                + ": its SSH channel was closed. It may still be running there.");
      }
      long durationMs = (System.nanoTime() - started) / 1_000_000;
      if (!ended) {
        channel.close(true);
        throw new NodeError(
            "The command did not finish within "
                + seconds
                + " s on "
                + h.settings.server()
                + ": its SSH channel was closed. It may still be running there; it is not sent"
                + " again.");
      }
      Integer exit = channel.getExitStatus();
      String signal = channel.getExitSignal();
      if (exit == null && signal == null && !session.isOpen()) {
        throw new NodeError(
            "The SSH connection to "
                + h.settings.server()
                + " was lost while the command ran; whether it finished is not known. It is not"
                + " sent again.");
      }
      ObjectNode result = host.json().objectNode();
      if (exit == null) result.putNull("exitCode");
      else result.put("exitCode", exit);
      if (signal != null) result.put("exitSignal", signal);
      String stdout = out.text(charset);
      String stderr = err.text(charset);
      result.put("stdout", stdout);
      result.put("stderr", stderr);
      result.put("stdoutCut", out.cut());
      result.put("stderrCut", err.cut());
      result.put("durationMs", durationMs);
      Message done;
      try {
        done = Path.parse(resultPath).write(in, result);
      } catch (IllegalArgumentException e) {
        throw new NodeError("Bad result path: " + Why.of(e), e);
      }
      boolean failed = exit == null || exit != 0;
      if (failed && Boolean.TRUE.equals(c.nonZeroIsError())) {
        return Outputs.error(done, exitWords(exit, signal, h.settings.address(), stderr));
      }
      return Outputs.to("out", done);
    } catch (RuntimeException | NodeError e) {
      channel.close(true);
      throw e;
    } finally {
      if (!channel.isClosed()) channel.close(false);
    }
  }

  private static String exitWords(Integer exit, String signal, String where, String stderr) {
    StringBuilder b = new StringBuilder("The command ");
    if (exit != null) b.append("exited with code ").append(exit);
    else if (signal != null) b.append("was ended by signal ").append(signal);
    else b.append("ended without an exit code");
    b.append(" on ").append(where).append('.');
    String tail = lastLines(stderr, ERROR_LINES);
    if (!tail.isEmpty()) b.append(" Standard error ends: ").append(tail);
    return b.toString();
  }

  /** The last lines of a text, joined with " | ", at most 500 characters. */
  static String lastLines(String text, int lines) {
    if (text == null || text.isBlank()) return "";
    String[] all = text.strip().split("\r?\n");
    int from = Math.max(0, all.length - lines);
    String joined = String.join(" | ", java.util.Arrays.copyOfRange(all, from, all.length));
    return joined.length() <= 500 ? joined : "\u2026" + joined.substring(joined.length() - 499);
  }

  /** Writes standard input on a thread of its own, then end of input; the time limit covers it. */
  private static void feed(ChannelExec channel, byte[] stdin) {
    OutputStream to = channel.getInvertedIn();
    if (stdin.length == 0) {
      closeQuietly(to);
      return;
    }
    Thread.ofVirtual()
        .name("ssh-stdin")
        .start(
            () -> {
              try {
                to.write(stdin);
                to.flush();
              } catch (IOException | RuntimeException e) {
                // the command ended or the channel was closed: what it read is what it got
              } finally {
                closeQuietly(to);
              }
            });
  }

  private static void closeQuietly(OutputStream s) {
    try {
      s.close();
    } catch (IOException | RuntimeException e) {
      // closed anyway
    }
  }

  private Outputs simulated(
      Message in, NodeHost<Config> host, SshNodes.Held h, String command, byte[] stdin, String resultPath)
      throws NodeError {
    ObjectNode preview = host.json().objectNode();
    preview.put("simulated", true);
    preview.put("wouldRun", command);
    preview.put("on", h.settings.address());
    preview.put("stdinBytes", stdin.length);
    host.log()
        .info(
            "Simulated: would run "
                + command
                + " on "
                + h.settings.address()
                + (stdin.length > 0 ? " with " + stdin.length + " bytes of standard input" : "")
                + "; nothing was sent.");
    try {
      return Outputs.to("out", Path.parse(resultPath).write(in, preview));
    } catch (IllegalArgumentException e) {
      throw new NodeError("Bad result path: " + Why.of(e), e);
    }
  }

  private static byte[] stdin(Config c, Message in, Charset charset) throws NodeError {
    if (blank(c.stdinPath())) return new byte[0];
    JsonNode v;
    try {
      v = Path.parse(c.stdinPath()).read(in);
    } catch (IllegalArgumentException e) {
      throw new NodeError("Bad standard input path: " + Why.of(e), e);
    }
    if (v == null || v.isNull() || v.isMissingNode()) return new byte[0];
    String text = v.isString() ? v.asString() : v.toString();
    return text.getBytes(charset);
  }

  static Charset charset(String name) throws NodeError {
    try {
      return blank(name) ? StandardCharsets.UTF_8 : Charset.forName(name.strip());
    } catch (IllegalArgumentException e) {
      throw new NodeError("Unknown encoding: " + name);
    }
  }

  private static int cap(Config c) {
    return c.outputCapMib() == null ? 1 : c.outputCapMib();
  }

  static boolean blank(String s) {
    return s == null || s.isBlank();
  }

  @Override
  public List<Problem> validate(Config c, DraftView draft) {
    List<Problem> problems = new ArrayList<>();
    SshNodes.checkService(c.service(), problems);
    if (blank(c.command())) {
      problems.add(Problem.error("command", "A command is required."));
    } else {
      Paths.checkTemplate("command", c.command(), problems);
      SshNodes.warnOutsideInput("command", c.command(), c.service(), "what runs", draft, problems);
    }
    if (!blank(c.stdinPath())) Paths.checkPath("stdinPath", c.stdinPath(), problems);
    if (!blank(c.resultPath())) Paths.checkPath("resultPath", c.resultPath(), problems);
    SshNodes.checkSeconds("timeLimitSeconds", c.timeLimitSeconds(), MAX_SECONDS, problems);
    if (c.outputCapMib() != null && (c.outputCapMib() < 1 || c.outputCapMib() > MAX_OUTPUT_MIB)) {
      problems.add(Problem.error("outputCapMib", "The output cap is 1 to 16 MiB."));
    }
    if (!blank(c.encoding()) && !Charset.isSupported(c.encoding().strip())) {
      problems.add(Problem.error("encoding", "Unknown encoding: " + c.encoding().strip()));
    }
    return problems;
  }

  /**
   * A stream's output up to a cap, counted past it: written by the SSH library's thread as data
   * arrives, so the command is never held up and nothing past the cap is kept.
   */
  static final class Capped extends OutputStream {
    private final long cap;
    private byte[] buf = new byte[8192];
    private int size;
    private boolean cut;

    Capped(long cap) {
      this.cap = cap;
    }

    @Override
    public synchronized void write(int b) {
      write(new byte[] {(byte) b}, 0, 1);
    }

    @Override
    public synchronized void write(byte[] b, int off, int len) {
      long room = cap - size;
      int take = (int) Math.min(room, len);
      if (take < len) cut = true;
      if (take <= 0) return;
      if (size + take > buf.length) {
        long want = Math.min(cap, Math.max((long) buf.length * 2, (long) size + take));
        buf = java.util.Arrays.copyOf(buf, (int) want);
      }
      System.arraycopy(b, off, buf, size, take);
      size += take;
    }

    synchronized boolean cut() {
      return cut;
    }

    /** The text kept; a character cut in two at the cap is left out. */
    synchronized String text(Charset charset) {
      int n = size;
      if (cut && charset.equals(StandardCharsets.UTF_8)) n = wholeUtf8(buf, n);
      String s = new String(buf, 0, n, charset);
      buf = new byte[0]; // the bytes are not needed once they are text
      return s;
    }

    /** The length without a UTF-8 sequence that the cut left incomplete at the end. */
    static int wholeUtf8(byte[] b, int n) {
      int i = n - 1;
      int back = 0;
      while (i >= 0 && back < 3 && (b[i] & 0xC0) == 0x80) {
        i--;
        back++;
      }
      if (i < 0) return n;
      int lead = b[i] & 0xFF;
      int need = lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : lead >= 0xC0 ? 2 : 1;
      return (n - i) < need ? i : n;
    }
  }
}
