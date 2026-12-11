// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.engine.Engine;
import com.modcron.engine.configuration.Connection;
import com.modcron.engine.configuration.Flow;
import com.modcron.engine.configuration.Node;
import com.modcron.engine.spi.InMemoryLogRepository;
import com.modcron.node.Configs;
import com.modcron.node.Field;
import com.modcron.node.Message;
import com.modcron.node.NodeHost;
import com.modcron.node.NodeType;
import com.modcron.node.Outputs;
import com.modcron.node.ProcessNode;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.apache.sshd.client.channel.ChannelExec;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * SSH In in a real engine, answered by a message at its reply connector: output, error and exit
 * code; the deadline; a flow that cannot take the command; a saved node from before the reply
 * connector; and clients that leave mid-command or cut their input short.
 */
class SshInTest {
  TestClient client;
  int port;
  Engine engine;
  InMemoryLogRepository logs;
  String key;
  long inboxBytes;
  com.modcron.engine.configuration.DeployResult deployed;

  /** Answers "you said: <command>" (and the input, if any), or waits when the command is "wait". */
  @NodeType(id = "ssh-test-echo", name = "Echo")
  public static class Echo implements ProcessNode<Echo.Config> {
    public record Config(@Field String note) {}

    @Override
    public com.modcron.node.Facts facts(Config c) {
      return com.modcron.node.Facts.none(); // plain: the draft check's rules see through it
    }

    @Override
    public Outputs onMessage(Message in, NodeHost<Config> host) throws Exception {
      String cmd = in.payload().path("command").asString();
      if (cmd.equals("wait")) Thread.sleep(1500);
      if (cmd.startsWith("big ")) { // an answer of that many characters, made by the flow
        var big = in.payload().deepCopy();
        ((tools.jackson.databind.node.ObjectNode) big)
            .put("stdout", "y".repeat(Integer.parseInt(cmd.substring(4))))
            .put("code", 0);
        return Outputs.to("out", in.withPayload(big));
      }
      var p = in.payload().deepCopy();
      ((tools.jackson.databind.node.ObjectNode) p)
          .put("stdout", "you said: " + cmd + (in.payload().has("stdin") ? " / " + in.payload().path("stdin").asString() : "") + "\n")
          .put("stderr", cmd.startsWith("fail") ? "it failed\n" : "")
          .put("code", cmd.startsWith("code ") ? Integer.parseInt(cmd.substring(5)) : cmd.startsWith("fail") ? 3 : 0);
      return Outputs.to("out", in.withPayload(p));
    }
  }

  /** Holds each message until the test lets it go, so the test can act while the flow works. */
  @NodeType(id = "ssh-test-gate", name = "Gate")
  public static class Gate implements ProcessNode<Gate.Config> {
    static volatile CountDownLatch open = new CountDownLatch(0);
    static volatile CountDownLatch reached = new CountDownLatch(1);

    public record Config(@Field String note) {}

    @Override
    public Outputs onMessage(Message in, NodeHost<Config> host) throws Exception {
      reached.countDown();
      open.await(20, TimeUnit.SECONDS);
      return Outputs.to("out", in);
    }
  }

  @BeforeEach
  void up() throws Exception {
    client = new TestClient();
    port = TestClient.freePort();
    key = "ssh-in-reply-" + port + "-";
    Gate.open = new CountDownLatch(0);
    Gate.reached = new CountDownLatch(1);
  }

  @AfterEach
  void down() {
    Gate.open.countDown();
    client.close();
    if (engine != null) engine.shutdown(Duration.ofSeconds(5));
  }

  /**
   * What the flow is made of: in → [gate →] echo, and echo's message wired back to in's reply
   * connector or not.
   */
  record Shape(boolean answered, boolean gate, int deadline, long workBytes) {
    Shape(boolean answered, boolean gate, int deadline) {
      this(answered, gate, deadline, 0);
    }
  }

  void flow(Shape shape) throws Exception {
    flow(shape, Map.of());
  }

  void flow(Shape shape, Map<String, Object> more) throws Exception {
    logs = new InMemoryLogRepository(100, 100, 10_000, 100);
    var b =
        Engine.builder()
            .classPathNodeTypes(false)
            .nodeTypes(
                SshIn.class,
                Echo.class,
                Gate.class,
                TestFlow.Sink.class)
            .ownSecrets(new com.modcron.engine.spi.OwnSecretsStore.InMemory())
            .socketsAnyPort(true, "127.0.0.1", Map.of())
            .logRepository(logs);
    if (shape.workBytes() > 0) b.workBytes(shape.workBytes(), Long.MAX_VALUE / 4);
    if (inboxBytes > 0) b.inboxBytes(inboxBytes);
    engine = b.build();
    engine.start();
    Map<String, Object> in = new HashMap<>();
    in.put("socket", port + "/tcp");
    in.put("allowedKeys", TestKeys.publicLine("ed25519"));
    in.put("deadlineSeconds", shape.deadline());
    in.put("exitCodePath", "payload.code");
    in.putAll(more);
    List<Node> nodes = new ArrayList<>();
    List<Connection> wires = new ArrayList<>();
    nodes.add(TestFlow.node("in", "ssh-in", in));
    nodes.add(TestFlow.node("echo", "ssh-test-echo", Map.of()));
    nodes.add(TestFlow.node("done", "ssh-test-sink", Map.of("key", key + "done")));
    nodes.add(TestFlow.node("err", "ssh-test-sink", Map.of("key", key + "error")));
    wires.add(TestFlow.wire("in", "done", "done"));
    if (shape.gate()) {
      nodes.add(TestFlow.node("gate", "ssh-test-gate", Map.of()));
      wires.add(TestFlow.wire("in", "out", "gate"));
      wires.add(TestFlow.wire("gate", "out", "echo"));
    } else {
      wires.add(TestFlow.wire("in", "out", "echo"));
    }
    var replies = shape.answered() ? List.of(TestFlow.answer("echo", "in")) : List.<com.modcron.engine.configuration.ReplyConnection>of();
    wires.add(TestFlow.wire("in", "error", "err"));
    String ns = engine.configure().draft().configuration().namespaces().getFirst().id();
    engine.configure().putFlow(TestFlow.flow(ns, nodes, wires, replies));
    try {
      deployed = engine.configure().deploy("test");
    } catch (com.modcron.engine.DraftInvalid e) {
      throw new AssertionError(e.problems().toString(), e);
    }
    SmallHeapServerMain.awaitListening(logs, port);
  }

  record Ran(String out, String err, Integer code) {}

  Ran run(String command, String stdin) throws Exception {
    try (ClientSession s = client.signIn(port, "builder", TestKeys.pair("ed25519"), null);
        ChannelExec ch = s.createExecChannel(command)) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      ByteArrayOutputStream err = new ByteArrayOutputStream();
      ch.setOut(out);
      ch.setErr(err);
      ch.open().verify(Duration.ofSeconds(10));
      try {
        if (stdin != null) ch.getInvertedIn().write(stdin.getBytes(StandardCharsets.UTF_8));
        ch.getInvertedIn().close();
      } catch (java.io.IOException e) {
        // answered (a refusal) before all the input was sent
      }
      ch.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), Duration.ofSeconds(20));
      return new Ran(
          out.toString(StandardCharsets.UTF_8),
          err.toString(StandardCharsets.UTF_8),
          ch.getExitStatus());
    }
  }

  Message done() throws InterruptedException {
    return TestFlow.Sink.of(key + "done").poll(10, TimeUnit.SECONDS);
  }

  String logText() {
    return String.join("\n", logs.lines(com.modcron.engine.LogQuery.all(10_000)).stream().map(l -> l.text()).toList());
  }

  // ---- by connector

  @Test
  void aMessageAtTheReplyConnectorAnswersWithItsOutputErrorAndExitCode() throws Exception {
    flow(new Shape(true, false, 60));
    Ran r = run("print report", null);
    assertThat(r).isEqualTo(new Ran("you said: print report\n", "", 0));
    Ran f = run("fail now", "the input");
    assertThat(f).isEqualTo(new Ran("you said: fail now / the input\n", "it failed\n", 3));
    assertThat(done()).as("done, once per command").isNotNull();
    assertThat(done()).isNotNull();
    assertThat(SshIn.waitingNow()).isZero();
  }

  @Test
  void anAnswerThatCannotBeMadeIsSaidToTheClientAndTheMessageLeavesByTheErrorOutput()
      throws Exception {
    flow(new Shape(true, false, 60));
    // the echo's code is a number; an exit code over 255 cannot be one
    Ran r = run("code 300", null);
    assertThat(r.code()).isEqualTo(1);
    assertThat(r.err()).isEqualTo(SshIn.NOT_ANSWERABLE);
    assertThat(SshIn.waitingNow()).isZero();
  }

  // ---- a saved node from before the reply connector

  @Test
  void aSavedNodeRunsWithTheConnectorAndItsAnswerSettingsAreTheDefaults() throws Exception {
    var saved = Configs.build(SshIn.Config.class, Map.of("socket", "2222/tcp"));
    assertThat(saved.stdout()).isEqualTo("payload.stdout");
    assertThat(saved.stderr()).isEqualTo("payload.stderr");
    assertThat(saved.exitCode()).isZero();
    assertThat(saved.exitCodePath()).isNull();
    assertThat(SshIn.class.getAnnotation(NodeType.class).replyConnector()).isTrue();

    // as saved before: none of the Answer settings in its config
    flow(new Shape(true, false, 60), Map.of("exitCodePath", ""));
    assertThat(run("print report", null)).isEqualTo(new Ran("you said: print report\n", "", 0));
    assertThat(run("fail now", null)).isEqualTo(new Ran("you said: fail now\n", "it failed\n", 0));
    // with its answer wired back, it deploys with no draft warning and no alarm of its own
    assertThat(deployed.warnings()).filteredOn(w -> "in".equals(w.nodeId())).isEmpty();
    assertThat(engine.monitor().alarms()).filteredOn(a -> "in".equals(a.nodeId())).isEmpty();
  }

  @Test
  void aSavedNodeWithNothingWiredBackGets124AtTheDeadline() throws Exception {
    flow(new Shape(false, false, 1));
    assertThat(deployed.warnings())
        .filteredOn(w -> "in".equals(w.nodeId()))
        .extracting(w -> w.message())
        .containsExactly(
            "Nobody answers: clients get exit code 124 after 1 s. Wire the answer back to this"
                + " node's reply connector.");
    assertThat(run("hello", null)).isEqualTo(new Ran("", "No answer from the flow in time\n", 124));
    assertThat(SshIn.waitingNow()).isZero();
  }

  // ---- the deadline

  @Test
  void withoutAnAnswerByTheDeadlineTheClientGets124InTodaysWords() throws Exception {
    flow(new Shape(true, true, 1));
    Gate.open = new CountDownLatch(1);
    long t0 = System.nanoTime();
    Ran r = run("slow", null);
    assertThat(r).isEqualTo(new Ran("", "No answer from the flow in time\n", 124));
    assertThat(Duration.ofNanos(System.nanoTime() - t0)).isLessThan(Duration.ofSeconds(10));
    Gate.open.countDown(); // the late reply finds the caller answered: nothing more is written
    assertThat(done()).isNotNull();
    assertThat(SshIn.waitingNow()).isZero();
    assertThat(run("next", null).code()).isZero();
  }

  // ---- a refused emit

  @Test
  void aCommandTheFlowCannotTakeIsRefusedWithBusyInWords() throws Exception {
    inboxBytes = 1 << 20; // the inboxes hold less than the command's input: the flow cannot take it
    flow(new Shape(true, false, 60), Map.of("largestInputKib", 4096));
    Ran r = run("store", "x".repeat(2 << 20));
    assertThat(r).isEqualTo(new Ran("", "busy, try again: the flow cannot take this command now\n", 75));
    assertThat(SshIn.waitingNow()).isZero();
    assertThat(run("small", null)).isEqualTo(new Ran("you said: small\n", "", 0));
  }

  // ---- robustness: clients that leave, input cut short

  @Test
  void aClientThatLeavesMidCommandIsLetGoAndTheLateReplyWritesNothing() throws Exception {
    flow(new Shape(true, true, 30));
    Gate.open = new CountDownLatch(1);
    try (ClientSession s = client.signIn(port, "builder", TestKeys.pair("ed25519"), null);
        ChannelExec ch = s.createExecChannel("slow")) {
      ch.open().verify(Duration.ofSeconds(10));
      ch.getInvertedIn().close();
      assertThat(Gate.reached.await(10, TimeUnit.SECONDS)).isTrue();
    } // the client leaves while the flow works
    long end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
    while (SshIn.waitingNow() > 0 && System.nanoTime() < end) Thread.sleep(20);
    assertThat(SshIn.waitingNow()).as("let go when the client left").isZero();
    Gate.open.countDown();
    assertThat(done()).as("the exchange ends at the late reply, long before the deadline").isNotNull();
    assertThat(run("next", null)).isEqualTo(new Ran("you said: next\n", "", 0));
  }

  @Test
  void inputCutShortByAClientThatLeavesStartsNothingThatHangsAndTheNextCommandIsAnswered()
      throws Exception {
    flow(new Shape(true, false, 30));
    for (int i = 0; i < 3; i++) {
      ClientSession s = client.signIn(port, "builder", TestKeys.pair("ed25519"), null);
      ChannelExec ch = s.createExecChannel("upper");
      ch.open().verify(Duration.ofSeconds(10));
      ch.getInvertedIn().write(new byte[64 * 1024]); // part of the input, never closed
      ch.getInvertedIn().flush();
      s.close(true); // the connection drops mid-input
    }
    long end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
    while (SshIn.waitingNow() > 0 && System.nanoTime() < end) Thread.sleep(20);
    assertThat(SshIn.waitingNow()).isZero();
    assertThat(run("upper", "some text")).isEqualTo(new Ran("you said: upper / some text\n", "", 0));
    assertThat(logText()).doesNotContain("Exception");
  }

  @Test
  void inputOverTheLimitIsRefusedInWordsAndTheNextCommandIsAnswered() throws Exception {
    flow(new Shape(true, false, 30));
    // Largest input defaults to 1024 KiB here (the flow does not set it)
    Ran r = run("upper", "x".repeat((1 << 20) + 1));
    assertThat(r.code()).isEqualTo(1);
    assertThat(r.err()).isEqualTo("input too large: 1024 KiB at most\n");
    assertThat(run("upper", "ok")).isEqualTo(new Ran("you said: upper / ok\n", "", 0));
  }
  @Test
  void limitTestInputWithNoRoomInWorkingMemoryIsRefusedInWordsWithExitCode75() throws Exception {
    Duration waited = SftpIn.waitForMemory;
    SftpIn.waitForMemory = Duration.ofMillis(200);
    try {
      flow(new Shape(true, false, 60, 256 * 1024)); // 256 KiB of working memory: 1 MiB has no room
      Ran r = run("store", "x".repeat(1 << 20));
      assertThat(r.code()).isEqualTo(75);
      assertThat(r.err())
          .isEqualTo("busy, try again shortly: the server is short of working memory for this input now\n");
      // input that fits is still taken
      assertThat(run("upper", "some text").out()).isEqualTo("you said: upper / some text\n");
    } finally {
      SftpIn.waitForMemory = waited;
    }
  }

  @Test
  void limitTestAnAnswerWithNoRoomInWorkingMemoryIsRefusedInWordsWithExitCode75() throws Exception {
    flow(new Shape(true, false, 60, 256 * 1024)); // 256 KiB of working memory: 1 MiB has no room
    Ran r = run("big " + (1 << 20), null);
    assertThat(r).isEqualTo(new Ran("", SshAnswer.NO_ROOM, 75));
    Message refused = TestFlow.Sink.of(key + "error").poll(10, TimeUnit.SECONDS);
    assertThat(refused).isNotNull();
    assertThat(refused.error().what()).contains("No room in working memory for the answer's output now");
    assertThat(SshIn.waitingNow()).isZero();
    // an answer that fits is still given, and the refused one's room was never taken
    assertThat(run("big 1000", null)).isEqualTo(new Ran("y".repeat(1000), "", 0));
    assertThat(run("big 1000", null).code()).isZero();
  }
}
