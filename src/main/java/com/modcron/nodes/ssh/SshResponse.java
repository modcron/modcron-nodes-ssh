// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.DraftView;
import com.modcron.node.Fact;
import com.modcron.node.Facts;
import com.modcron.node.Field;
import com.modcron.node.FieldKind;
import com.modcron.node.Message;
import com.modcron.node.NodeError;
import com.modcron.node.NodeHost;
import com.modcron.node.NodeType;
import com.modcron.node.Outputs;
import com.modcron.node.Path;
import com.modcron.node.ProcessNode;
import com.modcron.node.Problem;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import tools.jackson.databind.JsonNode;

/**
 * Answers a command SSH In received: its standard output, standard error and exit code. Kept for
 * old flows: a new flow wires its answer back to SSH In's reply connector instead.
 */
@NodeType(
    id = "ssh-response",
    name = "SSH Response",
    description =
        "Kept for old flows: answer through the reply connector of SSH In instead. Answers the SSH"
            + " command an SSH In node received, found by the session in the message: standard"
            + " output, standard error and an exit code, then the client's command ends. A client"
            + " that is gone, timed out or was answered already sends the message to the error"
            + " output.",
    category = "ssh",
    icon = "terminal",
    palette = false,
    replacedBy = "ssh-in",
    simulateSafe = true)
public class SshResponse implements ProcessNode<SshResponse.Config> {

  public record Config(
      @Field(
              label = "Session",
              kind = FieldKind.PATH,
              defaultValue = "\"payload.session\"",
              help = "Where the message holds the session SSH In gave it.")
          String session,
      @Field(
              label = "Standard output",
              kind = FieldKind.PATH,
              defaultValue = "\"payload.stdout\"",
              help =
                  "The path whose value the client gets as standard output: text as it is (UTF-8),"
                      + " anything else as its JSON text; nothing if absent.")
          String stdout,
      @Field(
              label = "Standard error",
              kind = FieldKind.PATH,
              defaultValue = "\"payload.stderr\"",
              help = "The path whose value the client gets as standard error, likewise.")
          String stderr,
      @Field(label = "Exit code", defaultValue = "0", help = "The exit code the client's command ends with, 0 to 255.")
          Integer exitCode,
      @Field(
              label = "Exit code path",
              kind = FieldKind.PATH,
              help = "Optional. A path whose number is the exit code instead.")
          String exitCodePath) {}

  @Override
  public Facts facts(Config c) {
    return Facts.of(Fact.answersCaller()); // the draft check sees the command answered
  }

  @Override
  public Outputs onMessage(Message in, NodeHost<Config> host) throws NodeError {
    Config c = host.config();
    String id = text(read(in, c.session(), "payload.session"));
    if (id == null || id.isBlank()) throw new NodeError("The message has no session at " + path(c.session(), "payload.session") + ".");
    int code = c.exitCode() == null ? 0 : c.exitCode();
    if (c.exitCodePath() != null && !c.exitCodePath().isBlank()) {
      JsonNode v = read(in, c.exitCodePath(), null);
      if (v == null || !v.isNumber()) throw new NodeError("The message has no number at " + c.exitCodePath() + " for the exit code.");
      code = v.asInt();
    }
    if (code < 0 || code > 255) throw new NodeError("The exit code is 0 to 255, not " + code + ".");
    byte[] out = bytes(read(in, c.stdout(), "payload.stdout"));
    byte[] err = bytes(read(in, c.stderr(), "payload.stderr"));
    if (host.simulating()) {
      host.log().info("Simulated: would answer session " + id + " with exit code " + code + " and " + out.length + " bytes of output.");
      return Outputs.to("out", in);
    }
    SshIn.Waiting w = SshIn.WAITING.get(id);
    if (w == null || !w.namespaceId.equals(host.node().namespaceId()) || !SshIn.WAITING.remove(id, w) || !w.answer(out, err, code)) {
      throw new NodeError("The caller is gone: its command ended (it left, or its deadline passed) or was answered already.");
    }
    // The engine holds the caller until it is answered or its deadline passes: say now that it was
    // answered, so nothing stays held for the rest of the deadline. The client has its answer
    // already; the engine ends the exchange (SSH In's done output) as answered earlier.
    try {
      host.answerCall(in, false);
    } catch (UnsupportedOperationException e) {
      // a server before Node API 0.10 (this plugin needs 0.10, so not reached): ends at the deadline
    }
    return Outputs.to("out", in);
  }

  private static JsonNode read(Message in, String path, String fallback) throws NodeError {
    String p = path(path, fallback);
    if (p == null) return null;
    try {
      return Path.parse(p).read(in);
    } catch (IllegalArgumentException e) {
      throw new NodeError("Bad path " + p + ": " + Why.of(e));
    }
  }

  private static String path(String path, String fallback) {
    return path == null || path.isBlank() ? fallback : path;
  }

  private static String text(JsonNode v) {
    if (v == null || v.isNull() || v.isMissingNode()) return null;
    return v.isString() ? v.asString() : v.toString();
  }

  private static byte[] bytes(JsonNode v) {
    String t = text(v);
    return t == null ? new byte[0] : t.getBytes(StandardCharsets.UTF_8);
  }

  @Override
  public List<Problem> validate(Config c, DraftView draft) {
    List<Problem> problems = new ArrayList<>();
    for (String[] f : new String[][] {{"session", c.session()}, {"stdout", c.stdout()}, {"stderr", c.stderr()}, {"exitCodePath", c.exitCodePath()}}) {
      if (f[1] != null && !f[1].isBlank()) Paths.checkPath(f[0], f[1], problems);
    }
    if (c.exitCode() != null && (c.exitCode() < 0 || c.exitCode() > 255)) {
      problems.add(Problem.error("exitCode", "The exit code is 0 to 255."));
    }
    if (draft != null && !draft.reachableUpstream("ssh-in")) {
      problems.add(Problem.warning(null, "No SSH In node is upstream: there is no command to answer."));
    }
    return problems;
  }
}
