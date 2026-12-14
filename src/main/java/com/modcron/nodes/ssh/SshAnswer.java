// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.MemoryEstimate;
import com.modcron.node.MemoryLease;
import com.modcron.node.Message;
import com.modcron.node.NodeError;
import com.modcron.node.NodeMemory;
import com.modcron.node.Overloaded;
import java.io.OutputStream;
import com.modcron.node.Path;
import com.modcron.node.Problem;
import java.nio.charset.StandardCharsets;
import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The answer to a waiting SSH command, read from a message: its standard output, standard error and
 * exit code, as SSH In's Answer settings say.
 */
record SshAnswer(byte[] stdout, byte[] stderr, int exitCode, MemoryLease lease) {

  SshAnswer(byte[] stdout, byte[] stderr, int exitCode) {
    this(stdout, stderr, exitCode, null);
  }

  /** Gives back the working memory the answer's bytes were counted on, once they are written. */
  void release() {
    if (lease != null) lease.close();
  }

  static final String NO_ROOM =
      "busy, try again shortly: the server is short of working memory for this answer now\n";

  private static final JsonMapper JSON = JsonMapper.builder().build();

  static final String STDOUT_HELP =
      "The path whose value the client gets as standard output: text as it is (UTF-8),"
          + " anything else as its JSON text; nothing if absent.";
  static final String STDERR_HELP =
      "The path whose value the client gets as standard error, likewise.";
  static final String EXIT_CODE_HELP = "The exit code the client's command ends with, 0 to 255.";
  static final String EXIT_CODE_PATH_HELP =
      "Optional. A path whose number is the exit code instead.";
  static final String CLOSE_WHEN_HELP =
      "Interactive mode: a path; when its value is true, the answer is printed and the session"
          + " ends with the answer's exit code. Anything else keeps the session open.";

  /** Whether the answer says to end the session: true at the Close when path (default payload.close). */
  static boolean closes(Message in, String closeWhenPath) throws NodeError {
    JsonNode v = read(in, closeWhenPath, "payload.close");
    return v != null && v.isBoolean() && v.asBoolean();
  }

  /** Reads the answer from a message, uncounted (for tests and small answers). */
  static SshAnswer from(
      Message in, String stdoutPath, String stderrPath, Integer exitCode, String exitCodePath)
      throws NodeError {
    return from(in, stdoutPath, stderrPath, exitCode, exitCodePath, NodeMemory.UNCOUNTED);
  }

  /**
   * Reads the answer from a message; a value that cannot be one is said in words. The bytes the
   * client gets are counted in working memory before they are made, exactly (the UTF-8 length of
   * a text, the length of a value's JSON text, measured without building it), and held on the
   * returned answer's lease until {@link #release}.
   *
   * @throws Overloaded if the server has no room for them now (nothing is held then)
   */
  static SshAnswer from(
      Message in,
      String stdoutPath,
      String stderrPath,
      Integer exitCode,
      String exitCodePath,
      NodeMemory memory)
      throws NodeError, Overloaded {
    int code = exitCode == null ? 0 : exitCode;
    if (exitCodePath != null && !exitCodePath.isBlank()) {
      JsonNode v = read(in, exitCodePath, null);
      if (v == null || !v.isNumber()) {
        throw new NodeError("The message has no number at " + exitCodePath + " for the exit code.");
      }
      code = v.asInt();
    }
    if (code < 0 || code > 255) throw new NodeError("The exit code is 0 to 255, not " + code + ".");
    JsonNode out = read(in, stdoutPath, "payload.stdout");
    JsonNode err = read(in, stderrPath, "payload.stderr");
    long outBytes = length(out);
    long errBytes = length(err);
    MemoryLease lease =
        memory.reserve(MemoryEstimate.bytes(outBytes) + MemoryEstimate.bytes(errBytes));
    try {
      return new SshAnswer(bytes(out, outBytes), bytes(err, errBytes), code, lease);
    } catch (RuntimeException | Error e) {
      lease.close();
      throw e;
    }
  }

  /** How many bytes the client gets for this value, counted without building them. */
  static long length(JsonNode v) {
    if (v == null || v.isNull() || v.isMissingNode()) return 0;
    if (v.isString()) return utf8Length(v.asString());
    CountingOut c = new CountingOut();
    JSON.writeValue(c, v);
    return c.count;
  }

  /** The UTF-8 length of a text, counted without encoding it. */
  static long utf8Length(String s) {
    long n = 0;
    for (int i = 0; i < s.length(); i++) {
      char ch = s.charAt(i);
      if (ch < 0x80) n += 1;
      else if (ch < 0x800) n += 2;
      else if (Character.isHighSurrogate(ch)
          && i + 1 < s.length()
          && Character.isLowSurrogate(s.charAt(i + 1))) {
        n += 4;
        i++;
      } else n += 3; // a lone surrogate is written as '?' (1 byte): over, never under
    }
    return n;
  }

  /** The bytes of this value, built into an array of the length counted for it. */
  private static byte[] bytes(JsonNode v, long length) {
    if (length == 0) return new byte[0];
    if (length > Integer.MAX_VALUE - 16) throw new IllegalStateException("answer too large");
    if (v.isString()) return v.asString().getBytes(StandardCharsets.UTF_8);
    Into into = new Into(new byte[(int) length]);
    JSON.writeValue(into, v);
    return into.buf;
  }

  private static final class CountingOut extends OutputStream {
    long count;

    @Override
    public void write(int b) {
      count++;
    }

    @Override
    public void write(byte[] b, int off, int len) {
      count += len;
    }
  }

  /** Writes into an array of the length counted, never growing it. */
  private static final class Into extends OutputStream {
    final byte[] buf;
    int at;

    Into(byte[] buf) {
      this.buf = buf;
    }

    @Override
    public void write(int b) {
      buf[at++] = (byte) b;
    }

    @Override
    public void write(byte[] b, int off, int len) {
      System.arraycopy(b, off, buf, at, len);
      at += len;
    }
  }

  /** An answer of words on standard error alone. */
  static SshAnswer words(String stderr, int exitCode) {
    return new SshAnswer(new byte[0], stderr.getBytes(StandardCharsets.UTF_8), exitCode);
  }

  /** The bytes the client gets. */
  long size() {
    return (long) stdout.length + stderr.length;
  }

  /** The draft check of the answer settings. */
  static void check(
      String stdout, String stderr, Integer exitCode, String exitCodePath, List<Problem> problems) {
    for (String[] f :
        new String[][] {{"stdout", stdout}, {"stderr", stderr}, {"exitCodePath", exitCodePath}}) {
      if (f[1] != null && !f[1].isBlank()) Paths.checkPath(f[0], f[1], problems);
    }
    if (exitCode != null && (exitCode < 0 || exitCode > 255)) {
      problems.add(Problem.error("exitCode", "The exit code is 0 to 255."));
    }
  }

  static JsonNode read(Message in, String path, String fallback) throws NodeError {
    String p = path(path, fallback);
    if (p == null) return null;
    try {
      return Path.parse(p).read(in);
    } catch (IllegalArgumentException e) {
      throw new NodeError("Bad path " + p + ": " + Why.of(e));
    }
  }

  static String path(String path, String fallback) {
    return path == null || path.isBlank() ? fallback : path;
  }

  static String text(JsonNode v) {
    if (v == null || v.isNull() || v.isMissingNode()) return null;
    return v.isString() ? v.asString() : v.toString();
  }

}
