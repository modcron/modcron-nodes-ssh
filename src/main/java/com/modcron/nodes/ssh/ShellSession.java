// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.HeldCaller;
import com.modcron.node.MemoryEstimate;
import com.modcron.node.MemoryLease;
import com.modcron.node.Message;
import com.modcron.node.NodeError;
import com.modcron.node.Overloaded;
import com.modcron.node.TriggerDisabled;
import com.modcron.node.TriggerHost;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import tools.jackson.databind.node.ObjectNode;

/**
 * One session of SSH In in Interactive mode: a client that asked for a shell. Each line the person
 * enters is one message, {@code {line, session, first, user, keyFingerprint}}, whose caller the
 * engine holds as for a command; its answer is printed whole, then the prompt. One line at a time:
 * what is typed while a line waits for its answer is kept (at most {@link #MOST_AHEAD} bytes; with a
 * terminal more is left out in words, without one reading waits) and taken once the answer is
 * printed. The session ends when the person leaves (Ctrl-D or {@code exit}
 * on an empty line, or the end of the input without a terminal), at the idle limit, when the
 * answer says so (Close when), or by the node action Close sessions; then one message on the
 * output {@code done}: {@code {session, user, lines, reason}}.
 *
 * <p>Everything a session holds is bounded and charged with its connection ({@link #HELD_BYTES}):
 * the line being typed, what is typed ahead, and the buffers to read and write; a line's text is
 * counted in working memory as it is made, and refused in words without room. Writes to the client happen under this session's lock, never on the engine's threads: the
 * held caller only hands the answer over.
 */
final class ShellSession implements Command {

  /** What is kept of the typing done while a line waits for its answer, in bytes. */
  static final int MOST_AHEAD = 64 * 1024;

  private static final int READ_BYTES = 8 * 1024;
  private static final int WRITE_BYTES = 16 * 1024;

  /**
   * What one session holds beyond the SSH connection's own buffers, charged with each connection in
   * Interactive mode: the line being typed and what is typed ahead (64 KiB each, at most), and the
   * read and write buffers. A line's text is counted in working memory when it is made.
   */
  static final int HELD_BYTES = LineEditor.MOST_BYTES + MOST_AHEAD + READ_BYTES + WRITE_BYTES + 8 * 1024;

  /** The idle limit's unit (a minute; shorter in tests). */
  static volatile Duration idleUnit = Duration.ofMinutes(1);

  static final String TOO_LONG = "That line is too long: 64 KB at most. It was not sent.\n";
  static final String TOO_MUCH_AHEAD =
      "Too much typed while waiting for the answer: 64 KB at most. The rest was left out.\n";
  static final String BUSY = "busy, try again: the flow cannot take this line now\n";
  static final String NO_ROOM =
      "busy, try again shortly: the server is short of working memory for this line now\n";
  static final String NOT_STARTED = "this line could not start a flow\n";
  static final String CLOSED_BY_ACTION = "This session was closed from Modcron.\n";

  static String idleWords(int minutes) {
    return "Closed after " + minutes + (minutes == 1 ? " minute" : " minutes") + " without input.\n";
  }

  /** Why a session ended, as the output done says it. */
  enum Reason {
    /** The person closed it: Ctrl-D or exit on an empty line, or the end of the input. */
    ENDED("ended"),
    /** The client went away without closing it. */
    LEFT("left"),
    /** Nothing was typed for the idle limit. */
    IDLE("idle"),
    /** The flow's answer said to close it (Close when). */
    FLOW("flow"),
    /** The node action Close sessions. */
    CLOSED("closed"),
    /** The node stopped. */
    STOPPED("stopped");

    final String word;

    Reason(String word) {
      this.word = word;
    }
  }

  /** What a session needs from its node. */
  interface Node {
    TriggerHost<SshIn.Config> host();

    SshIn.Config config();

    Duration deadline();

    void opened(ShellSession c);

    void closed(ShellSession c);
  }

  private final Node node;
  private final TriggerHost<SshIn.Config> host;
  private final SshIn.Config config;
  private final String session = "ssh-" + UUID.randomUUID();
  private final int idleMinutes;
  private final byte[] prompt;
  private final byte[] greeting;

  private InputStream in;
  private OutputStream out;
  private OutputStream err;
  private ExitCallback exit;
  private volatile Thread reader;
  private volatile Thread watcher;
  private volatile long lastInput = System.nanoTime();

  // guarded by this
  private LineEditor editor;
  private String user;
  private String keyFingerprint;
  private Turn waiting;
  private final byte[] ahead = new byte[MOST_AHEAD];
  private int aheadSize;
  private boolean aheadCut;
  private boolean inputEnded;
  private boolean ended;
  private int lines;
  private final byte[] scratch = new byte[WRITE_BYTES];

  ShellSession(Node node) {
    this.node = node;
    this.host = node.host();
    this.config = node.config();
    this.idleMinutes = SshIn.idleMinutes(config);
    String p = config.prompt() == null ? SshIn.DEFAULT_PROMPT : config.prompt();
    this.prompt = p.getBytes(StandardCharsets.UTF_8);
    String g = config.greeting();
    this.greeting = g == null || g.isEmpty() ? null : (g.endsWith("\n") ? g : g + "\n").getBytes(StandardCharsets.UTF_8);
  }

  String session() {
    return session;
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
    boolean terminal = channel instanceof SshIn.TerminalChannel t && t.terminal();
    synchronized (this) {
      editor = new LineEditor(terminal);
      user = SshListener.user(s);
      keyFingerprint = SshListener.keyFingerprint(s);
    }
    node.opened(this);
    reader = Thread.ofVirtual().name("ssh-in-" + session).start(this::read);
    watcher = Thread.ofVirtual().name("ssh-in-idle-" + session).start(this::watchIdle);
  }

  // ---- input

  private void read() {
    synchronized (this) {
      if (editor.terminal()) {
        if (greeting != null) show(out, greeting, greeting.length);
        show(out, prompt, prompt.length);
      }
    }
    byte[] buf = new byte[READ_BYTES];
    try {
      int n;
      while ((n = in.read(buf)) >= 0) {
        if (n == 0) continue;
        lastInput = System.nanoTime();
        synchronized (this) {
          // Without a terminal nothing is typed by hand (no Ctrl-C to watch for): when what is kept
          // is full, reading waits for the answer, so piped input of any length is taken whole.
          while (!editor.terminal() && waiting != null && aheadSize + n > MOST_AHEAD && !ended) wait();
          if (ended) return;
          took(buf, n);
          if (ended) return;
        }
      }
      synchronized (this) {
        inputEnded = true;
        // with a terminal the person closes with Ctrl-D or exit: the input ending means the client
        // is going away; without one it is the end of what was piped, taken once all is answered
        if (editor.terminal()) close(0, Reason.LEFT);
        else if (waiting == null) ready();
      }
    } catch (IOException | InterruptedException e) {
      left();
    }
  }

  /** Bytes from the client: to the editor when no line waits, else kept for later. */
  private void took(byte[] b, int n) {
    int from = 0;
    if (waiting != null && editor.terminal()) {
      int ctrlC = -1;
      for (int i = n - 1; i >= 0; i--) {
        if (b[i] == 0x03) {
          ctrlC = i;
          break;
        }
      }
      if (ctrlC >= 0) { // stop waiting: what was typed ahead before it goes too, as in a terminal
        waiting.cancel();
        waiting = null;
        aheadSize = 0;
        aheadCut = false;
        show(out, "^C\n");
        show(out, prompt, prompt.length);
        from = ctrlC + 1;
      }
    }
    feed(b, from, n - from);
  }

  /** Feeds these bytes to the editor while no line waits; from a line on, keeps them for later. */
  private void feed(byte[] b, int off, int len) {
    int i = off;
    int end = off + len;
    while (i < end && waiting == null && !ended && !editor.ended()) {
      i += editor.feed(b, i, 1, sink);
    }
    if (i < end && waiting != null) keep(b, i, end - i);
  }

  private void keep(byte[] b, int off, int len) {
    int room = MOST_AHEAD - aheadSize;
    int n = Math.min(room, len);
    System.arraycopy(b, off, ahead, aheadSize, n);
    aheadSize += n;
    if (n < len && !aheadCut) {
      aheadCut = true;
      show(err, TOO_MUCH_AHEAD);
    }
  }

  /** No line waits: take what was typed ahead, then the end of the input if it came. */
  private void ready() {
    notifyAll(); // a reader waiting for room in what is kept
    if (aheadSize > 0) {
      byte[] kept = Arrays.copyOf(ahead, aheadSize);
      aheadSize = 0;
      aheadCut = false;
      feed(kept, 0, kept.length);
    }
    // a last line without a line end goes first; the end comes once it is answered
    if (inputEnded && waiting == null && aheadSize == 0 && !ended) {
      editor.finish(sink);
      if (waiting == null && !ended) editor.finish(sink); // the last line was refused: end now
    }
  }

  private final LineEditor.Sink sink =
      new LineEditor.Sink() {
        @Override
        public void line(byte[] bytes, int length) {
          // the line's text (and the decoder's own copy) is counted in working memory before it is
          // made, and given back once the message is the engine's to count (or refused)
          try (MemoryLease lease = host.memory().reserve(MemoryEstimate.text(length) + MemoryEstimate.bytes(2L * length))) {
            String text = new String(bytes, 0, length, StandardCharsets.UTF_8);
            if (text.strip().equals("exit")) {
              close(0, Reason.ENDED);
              return;
            }
            send(text);
          } catch (Overloaded e) {
            show(err, NO_ROOM);
            showPrompt();
          }
        }

        @Override
        public void tooLong() {
          show(err, TOO_LONG);
          showPrompt();
        }

        @Override
        public void interrupt() {
          showPrompt();
        }

        @Override
        public void end() {
          close(0, Reason.ENDED);
        }

        @Override
        public void echo(byte[] bytes) {
          show(out, bytes, bytes.length);
        }
      };

  /** One line to the flow: a message whose caller the engine holds until its answer comes. */
  private void send(String line) {
    ObjectNode p = host.json().objectNode();
    p.put("line", line);
    p.put("session", session);
    p.put("first", lines == 0);
    p.put("user", user);
    if (keyFingerprint == null) p.putNull("keyFingerprint");
    else p.put("keyFingerprint", keyFingerprint);
    lines++;
    Turn turn = new Turn();
    waiting = turn;
    try {
      host.emitHeld("out", host.newMessage(p), node.deadline(), turn);
    } catch (TriggerDisabled e) { // Overloaded too: the flow is busy
      refused(turn, BUSY);
    } catch (RuntimeException e) {
      refused(turn, NOT_STARTED);
    }
  }

  private void refused(Turn turn, String words) {
    turn.cancel();
    if (waiting == turn) waiting = null;
    show(err, words);
    showPrompt();
  }

  // ---- answers

  /** The answer of the line now waiting, handed over by its caller: print it, then the prompt. */
  private void answered(Turn turn, SshAnswer a, boolean close) {
    synchronized (this) {
      try {
        if (ended || waiting != turn) return;
        waiting = null;
        print(out, a.stdout());
        print(err, a.stderr());
        boolean endsInLine = endsInLine(a.stderr().length > 0 ? a.stderr() : a.stdout());
        if (!endsInLine && editor.terminal() && a.size() > 0) show(out, "\n");
        if (close) {
          close(a.exitCode(), Reason.FLOW);
          return;
        }
      } finally {
        a.release();
      }
      lastInput = System.nanoTime(); // the idle limit counts from the answer
      showPrompt();
      ready();
    }
  }

  private static boolean endsInLine(byte[] b) {
    return b.length == 0 || b[b.length - 1] == '\n';
  }

  // ---- the end

  /** Ends the session with this exit code; the output done says why. */
  private void close(int code, Reason reason) {
    if (ended) return;
    ended = true;
    notifyAll();
    if (waiting != null) {
      waiting.cancel();
      waiting = null;
    }
    try {
      out.flush();
    } catch (IOException e) {
      // gone already
    }
    exit.onExit(code);
    finished(reason);
  }

  /** The client went away: the session ends without writing to it. */
  private void left() {
    synchronized (this) {
      if (ended) return;
      ended = true;
      notifyAll();
      if (waiting != null) {
        waiting.cancel();
        waiting = null;
      }
    }
    finished(stopping ? Reason.STOPPED : Reason.LEFT);
  }

  /** Set when the node stops: a session cut by it ended for that reason, not the client's. */
  private volatile boolean stopping;

  private void finished(Reason reason) {
    node.closed(this);
    Thread w = watcher;
    if (w != null && w != Thread.currentThread()) w.interrupt();
    ObjectNode p = host.json().objectNode();
    p.put("session", session);
    p.put("user", user);
    p.put("lines", lines);
    p.put("reason", reason.word);
    try {
      host.emit("done", host.newMessage(p));
    } catch (RuntimeException e) {
      // the node is stopping, or the flow cannot take it: the session has ended anyway
      SshConnections.safely(() -> host.log().info("Session " + session + " ended (" + reason.word + ")."));
    }
  }

  /** The node action Close sessions: ends it with a line of words. */
  void closeFromModcron() {
    endWith(CLOSED_BY_ACTION, Reason.CLOSED);
  }

  /**
   * The node stops. The server closes the node's connections before it stops the node, so nothing
   * more reaches the client: the session ends as the connection drops, and the node log says so.
   */
  void stop() {
    stopping = true;
  }

  private void endWith(String words, Reason reason) {
    // on a thread of its own: the words wait while the client's window is full
    Thread.ofVirtual()
        .name("ssh-in-close-" + session)
        .start(
            () -> {
              synchronized (this) {
                if (ended) return;
                if (editor.terminal() && !editor.empty()) show(out, "\n");
                show(err, words);
                close(0, reason);
              }
            });
  }

  /** Closes the session once nothing was typed for the idle limit; never while a line waits. */
  private void watchIdle() {
    long limit = idleUnit.toNanos() * idleMinutes;
    try {
      while (true) {
        long left = lastInput + limit - System.nanoTime();
        if (left > 0) {
          Thread.sleep(Duration.ofNanos(left));
          continue;
        }
        synchronized (this) {
          if (ended) return;
          if (waiting != null) {
            lastInput = System.nanoTime(); // waiting for an answer is not idle; the deadline bounds it
            continue;
          }
          if (editor.terminal()) show(out, "\n");
          show(err, idleWords(idleMinutes));
          close(0, Reason.IDLE);
          return;
        }
      }
    } catch (InterruptedException e) {
      // the session ended
    }
  }

  @Override
  public void destroy(ChannelSession channel) {
    Thread t = reader;
    if (t != null) t.interrupt();
    // not under the lock: a write may be waiting for this very channel's window
    Thread.ofVirtual().name("ssh-in-gone-" + session).start(this::left);
  }

  // ---- writing

  private void showPrompt() {
    if (editor.terminal() && !ended) show(out, prompt, prompt.length);
  }

  private void show(OutputStream to, String words) {
    byte[] b = words.getBytes(StandardCharsets.UTF_8);
    show(to, b, b.length);
  }

  private void print(OutputStream to, byte[] b) {
    if (b.length > 0) show(to, b, b.length);
  }

  /**
   * Writes to the client; with a terminal each line feed goes as CR LF (the client's terminal is
   * raw: nothing else does that). A client that is gone ends the session.
   */
  private void show(OutputStream to, byte[] b, int len) {
    if (ended) return;
    try {
      if (!editor.terminal()) {
        to.write(b, 0, len);
      } else {
        int n = 0;
        for (int i = 0; i < len; i++) {
          if (n >= scratch.length - 1) {
            to.write(scratch, 0, n);
            n = 0;
          }
          if (b[i] == '\n' && (i == 0 || b[i - 1] != '\r')) scratch[n++] = '\r';
          scratch[n++] = b[i];
        }
        if (n > 0) to.write(scratch, 0, n);
      }
      to.flush();
    } catch (IOException e) {
      ended = true; // the client is gone: nothing more is written
      if (waiting != null) {
        waiting.cancel();
        waiting = null;
      }
      Thread.ofVirtual().start(() -> finished(Reason.LEFT));
    }
  }

  /**
   * The caller of one line, held by the engine: it hands the answer to the session, once, however
   * it ends. A line whose wait was stopped (Ctrl-C) or whose session ended gets nothing: its late
   * answer counts as answered earlier.
   */
  final class Turn implements HeldCaller {
    private final AtomicBoolean done = new AtomicBoolean();
    private volatile Answered refused;

    /** Stops waiting for this line's answer. */
    void cancel() {
      done.set(true);
    }

    @Override
    public Answered answer(Message message) throws NodeError {
      if (done.get()) return Answered.earlier();
      SshAnswer a;
      boolean close;
      try {
        a = SshAnswer.from(
            message, config.stdout(), config.stderr(), config.exitCode(), config.exitCodePath(),
            host.memory());
      } catch (Overloaded e) {
        Answered given = hand(SshAnswer.words(SshAnswer.NO_ROOM, 75), false);
        if (!given.answeredEarlier()) refused = given;
        throw new NodeError(
            "No room in working memory for the answer's output now, so the session was told the"
                + " server is busy: " + Why.of(e));
      } catch (NodeError e) {
        Answered given = hand(SshAnswer.words(SshIn.NOT_ANSWERABLE, 1), false);
        if (!given.answeredEarlier()) refused = given;
        throw e;
      }
      try {
        close = SshAnswer.closes(message, config.closeWhen());
      } catch (NodeError e) {
        a.release();
        Answered given = hand(SshAnswer.words(SshIn.NOT_ANSWERABLE, 1), false);
        if (!given.answeredEarlier()) refused = given;
        throw e;
      }
      return hand(a, close);
    }

    @Override
    public Answered timedOut() {
      return hand(SshAnswer.words(SshIn.TIMED_OUT, 124), false);
    }

    @Override
    public Answered gone(String why) {
      Answered already = refused;
      if (already != null) return already;
      return hand(SshAnswer.words(SshIn.GONE, 75), false);
    }

    private Answered hand(SshAnswer a, boolean close) {
      if (!done.compareAndSet(false, true)) {
        a.release();
        return Answered.earlier();
      }
      // printed on a thread of its own: the engine's thread never waits on the client
      Thread.ofVirtual().name("ssh-in-answer-" + session).start(() -> answered(this, a, close));
      return new Answered(a.exitCode(), a.size());
    }
  }
}
