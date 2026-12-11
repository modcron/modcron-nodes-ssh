// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.Message;
import com.modcron.node.NodeError;
import com.modcron.node.Path;
import com.modcron.node.Problem;
import java.nio.charset.StandardCharsets;
import java.util.List;
import tools.jackson.databind.JsonNode;

/**
 * The answer to a waiting SSH command, read from a message: its standard output, standard error and
 * exit code, as SSH In's Answer settings say.
 */
record SshAnswer(byte[] stdout, byte[] stderr, int exitCode) {

  static final String STDOUT_HELP =
      "The path whose value the client gets as standard output: text as it is (UTF-8),"
          + " anything else as its JSON text; nothing if absent.";
  static final String STDERR_HELP =
      "The path whose value the client gets as standard error, likewise.";
  static final String EXIT_CODE_HELP = "The exit code the client's command ends with, 0 to 255.";
  static final String EXIT_CODE_PATH_HELP =
      "Optional. A path whose number is the exit code instead.";

  /** Reads the answer from a message; a value that cannot be one is said in words. */
  static SshAnswer from(
      Message in, String stdoutPath, String stderrPath, Integer exitCode, String exitCodePath)
      throws NodeError {
    int code = exitCode == null ? 0 : exitCode;
    if (exitCodePath != null && !exitCodePath.isBlank()) {
      JsonNode v = read(in, exitCodePath, null);
      if (v == null || !v.isNumber()) {
        throw new NodeError("The message has no number at " + exitCodePath + " for the exit code.");
      }
      code = v.asInt();
    }
    if (code < 0 || code > 255) throw new NodeError("The exit code is 0 to 255, not " + code + ".");
    return new SshAnswer(
        bytes(read(in, stdoutPath, "payload.stdout")),
        bytes(read(in, stderrPath, "payload.stderr")),
        code);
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

  private static byte[] bytes(JsonNode v) {
    String t = text(v);
    return t == null ? new byte[0] : t.getBytes(StandardCharsets.UTF_8);
  }
}
