// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.engine.Engine;
import com.modcron.engine.configuration.Connection;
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
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.apache.sshd.client.channel.ChannelExec;
import org.apache.sshd.client.channel.ChannelShell;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * SSH In in Interactive mode, in a real engine, with MINA's client as the person at the keyboard:
 * turns of a conversation with and without a terminal, typing while a line waits, Ctrl-C both
 * ways, Ctrl-D and exit, the idle limit, an answer with a non-zero exit code, the deadline, a line
 * over the limit, the answer closing the session, the action Close sessions, a command in
 * Interactive mode, and a node saved before Mode.
 */
class InteractiveTest {
  static final String CTRL_C = "\u0003";
  static final String CTRL_D = "\u0004";

  TestClient client;
  int port;
  Engine engine;
  InMemoryLogRepository logs;
  String key;
  com.modcron.engine.configuration.DeployResult deployed;
  Duration idleUnit;
  long workBytes;
  com.modcron.engine.Connections share;

  /**
   * Answers each line (or command): "you said: <line>"; "fail" with standard error and exit code 3;
   * "bye" closing the session with exit code 4; "silent" not at all; "wait…" once the test lets it.
   */
  @NodeType(id = "ssh-test-chat", name = "Chat")
  public static class Chat implements ProcessNode<Chat.Config> {
    static final LinkedBlockingQueue<JsonNode> SEEN = new LinkedBlockingQueue<>();
    static volatile CountDownLatch open = new CountDownLatch(0);
    static volatile CountDownLatch reached = new CountDownLatch(1);

    public record Config(@Field String note) {}

    @Override
    public com.modcron.node.Facts facts(Config c) {
      return com.modcron.node.Facts.none();
    }

    @Override
    public Outputs onMessage(Message in, NodeHost<Config> host) throws Exception {
      JsonNode p = in.payload();
      String line = p.has("line") ? p.path("line").asString() : p.path("command").asString();
      SEEN.add(p.deepCopy());
      if (line.startsWith("wait")) {
        reached.countDown();
        open.await(20, TimeUnit.SECONDS);
      }
      if (line.equals("silent")) return Outputs.none();
      ObjectNode q = (ObjectNode) p.deepCopy();
      if (line.equals("fail")) {
        q.put("stderr", "it failed\n").put("code", 3);
      } else if (line.equals("bye")) {
        q.put("stdout", "Bye!\n").put("close", true).put("code", 4);
      } else {
        q.put("stdout", "you said: " + line + "\n").put("code", 0);
      }
      return Outputs.to("out", in.withPayload(q));
    }
  }

  @BeforeEach
  void up() {
    client = new TestClient();
    port = TestClient.freePort();
    key = "ssh-interactive-" + java.util.UUID.randomUUID() + "-"; // never a queue an earlier test fed
    Chat.SEEN.clear();
    Chat.open = new CountDownLatch(0);
    Chat.reached = new CountDownLatch(1);
    idleUnit = ShellSession.idleUnit;
  }

  @AfterEach
  void down() {
    Chat.open.countDown();
    ShellSession.idleUnit = idleUnit;
    client.close();
    if (engine != null) engine.shutdown(Duration.ofSeconds(5));
  }

  void flow(Map<String, Object> settings) throws Exception {
    flow(settings, true);
  }

  /** in → chat, chat's message wired back to in's reply connector (or not), done to a sink. */
  void flow(Map<String, Object> settings, boolean answered) throws Exception {
    logs = new InMemoryLogRepository(100, 100, 10_000, 100);
    var b =
        Engine.builder()
            .classPathNodeTypes(false)
            .nodeTypes(SshIn.class, Chat.class, TestFlow.Sink.class)
            .ownSecrets(new com.modcron.engine.spi.OwnSecretsStore.InMemory())
            .socketsAnyPort(true, "127.0.0.1", Map.of())
            .logRepository(logs);
    if (workBytes > 0) b.workBytes(workBytes, Long.MAX_VALUE / 4);
    if (share != null) b.connections(share);
    engine = b.build();
    engine.start();
    Map<String, Object> in = new HashMap<>();
    in.put("socket", port + "/tcp");
    in.put("allowedKeys", TestKeys.publicLine("ed25519"));
    in.put("exitCodePath", "payload.code");
    in.put("mode", "interactive");
    in.putAll(settings);
    in.values().removeIf(java.util.Objects::isNull); // a setting given as null: not in the saved config
    List<Node> nodes = new ArrayList<>();
    List<Connection> wires = new ArrayList<>();
    nodes.add(TestFlow.node("in", "ssh-in", in));
    nodes.add(TestFlow.node("chat", "ssh-test-chat", Map.of()));
    nodes.add(TestFlow.node("done", "ssh-test-sink", Map.of("key", key + "done")));
    wires.add(TestFlow.wire("in", "out", "chat"));
    wires.add(TestFlow.wire("in", "done", "done"));
    var replies =
        answered
            ? List.of(TestFlow.answer("chat", "in"))
            : List.<com.modcron.engine.configuration.ReplyConnection>of();
    String ns = engine.configure().draft().configuration().namespaces().getFirst().id();
    engine.configure().putFlow(TestFlow.flow(ns, nodes, wires, replies));
    try {
      deployed = engine.configure().deploy("test");
    } catch (com.modcron.engine.DraftInvalid e) {
      throw new AssertionError(e.problems().toString(), e);
    }
    SmallHeapServerMain.awaitListening(logs, port);
  }

  Terminal terminal() throws Exception {
    return new Terminal(client, port, true);
  }

  /** The message on done that says a session ended (done also reports each line's exchange). */
  JsonNode sessionEnd() throws InterruptedException {
    long end = System.nanoTime() + Duration.ofSeconds(15).toNanos();
    while (System.nanoTime() < end) {
      Message m = TestFlow.Sink.of(key + "done").poll(100, TimeUnit.MILLISECONDS);
      if (m != null && m.payload().has("reason")) return m.payload();
    }
    throw new AssertionError("No message on done said the session ended");
  }

  List<String> linesSeen() {
    return Chat.SEEN.stream().map(p -> p.path("line").asString()).toList();
  }

  // ---- turns

  @Test
  void threeTurnsWithATerminalEachLineOneMessageOfOneSession() throws Exception {
    flow(Map.of("greeting", "Hello from the flow"));
    try (Terminal t = terminal()) {
      t.await("Hello from the flow\r\n> ");
      for (String line : List.of("one", "two", "three")) {
        t.type(line + "\r");
        assertThat(t.await("you said: " + line + "\r\n> ")).startsWith(line + "\r\n");
      }
      t.type(CTRL_D);
      assertThat(t.exitCode()).isZero();
    }
    List<JsonNode> seen = new ArrayList<>(Chat.SEEN);
    assertThat(seen).extracting(p -> p.path("line").asString()).containsExactly("one", "two", "three");
    assertThat(seen).extracting(p -> p.path("first").asBoolean()).containsExactly(true, false, false);
    String session = seen.getFirst().path("session").asString();
    assertThat(session).isNotBlank();
    assertThat(seen).allSatisfy(p -> assertThat(p.path("session").asString()).isEqualTo(session));
    assertThat(seen).allSatisfy(p -> assertThat(p.path("user").asString()).isEqualTo("builder"));
    assertThat(seen).allSatisfy(p -> assertThat(p.path("keyFingerprint").asString()).startsWith("SHA256:"));
    JsonNode end = sessionEnd();
    assertThat(end.path("session").asString()).isEqualTo(session);
    assertThat(end.path("user").asString()).isEqualTo("builder");
    assertThat(end.path("lines").asInt()).isEqualTo(3);
    assertThat(end.path("reason").asString()).isEqualTo("ended");
  }

  @Test
  void withoutATerminalPlainLinesInAndAnswersOutAsEchoHiPipedToSsh() throws Exception {
    flow(Map.of("greeting", "Hello from the flow"));
    try (ClientSession s = client.signIn(port, "builder", TestKeys.pair("ed25519"), null);
        ChannelShell ch = s.createShellChannel()) {
      ch.setUsePty(false);
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      ByteArrayOutputStream err = new ByteArrayOutputStream();
      ch.setOut(out);
      ch.setErr(err);
      ch.open().verify(Duration.ofSeconds(10));
      String exact = "y".repeat(LineEditor.MOST_BYTES); // a line at the limit is taken
      ch.getInvertedIn().write(("hi\r\nthere\n" + exact + "\nlast").getBytes(StandardCharsets.UTF_8));
      ch.getInvertedIn().close();
      ch.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), Duration.ofSeconds(20));
      assertThat(out.toString(StandardCharsets.UTF_8))
          .isEqualTo("you said: hi\nyou said: there\nyou said: " + exact + "\nyou said: last\n");
      assertThat(err.toString(StandardCharsets.UTF_8)).isEmpty();
      assertThat(ch.getExitStatus()).isZero();
    }
    assertThat(linesSeen()).containsExactly("hi", "there", "y".repeat(LineEditor.MOST_BYTES), "last");
    JsonNode end = sessionEnd();
    assertThat(end.path("lines").asInt()).isEqualTo(4);
    assertThat(end.path("reason").asString()).isEqualTo("ended");
  }

  @Test
  void onDoneAFlowTellsASessionsEndFromEachLinesByReasonAndSession() throws Exception {
    flow(Map.of());
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("one\r");
      t.await("you said: one\r\n> ");
      t.type("two\r");
      t.await("you said: two\r\n> ");
      t.type("exit\r");
      assertThat(t.exitCode()).isZero();
    }
    List<JsonNode> done = new ArrayList<>();
    long end = System.nanoTime() + Duration.ofSeconds(15).toNanos();
    while (System.nanoTime() < end && done.stream().noneMatch(p -> p.has("reason"))) {
      Message m = TestFlow.Sink.of(key + "done").poll(100, TimeUnit.MILLISECONDS);
      if (m != null) done.add(m.payload());
    }
    // what a flow's filter on payload.reason (or payload.session) keeps: the session's end alone
    List<JsonNode> ends = done.stream().filter(p -> p.has("reason")).toList();
    List<JsonNode> lines = done.stream().filter(p -> !p.has("reason")).toList();
    assertThat(ends).singleElement().satisfies(p -> {
      assertThat(p.has("session")).isTrue();
      assertThat(p.has("ended")).isFalse();
      assertThat(p.has("status")).isFalse();
    });
    assertThat(lines).hasSize(2).allSatisfy(p -> {
      assertThat(p.has("ended")).isTrue();
      assertThat(p.has("status")).isTrue();
      assertThat(p.has("session")).isFalse();
    });
  }

  // ---- one line at a time

  @Test
  void typingWhileALineWaitsIsKeptAndTakenAfterItsAnswer() throws Exception {
    flow(Map.of());
    Chat.open = new CountDownLatch(1);
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("wait\r");
      assertThat(Chat.reached.await(10, TimeUnit.SECONDS)).isTrue();
      t.type("next\r");
      Thread.sleep(200);
      assertThat(t.shown()).doesNotContain("next"); // kept, not shown or sent yet
      assertThat(linesSeen()).containsExactly("wait");
      Chat.open.countDown();
      t.await("you said: wait\r\n> ");
      assertThat(t.await("you said: next\r\n> ")).startsWith("next\r\n");
    }
    assertThat(linesSeen()).containsExactly("wait", "next");
  }

  @Test
  void ctrlCDropsTheLineBeingTyped() throws Exception {
    flow(Map.of());
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("abc" + CTRL_C);
      t.await("abc^C\r\n> ");
      t.type("def\r");
      t.await("you said: def\r\n> ");
    }
    assertThat(linesSeen()).containsExactly("def");
  }

  @Test
  void ctrlCStopsWaitingForTheAnswerAndItsLateAnswerIsNotShown() throws Exception {
    flow(Map.of());
    Chat.open = new CountDownLatch(1);
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("wait\r");
      assertThat(Chat.reached.await(10, TimeUnit.SECONDS)).isTrue();
      t.type(CTRL_C);
      t.await("^C\r\n> ");
      Chat.open.countDown(); // the late answer finds the line no longer waiting
      t.type("after\r");
      t.await("you said: after\r\n> ");
      assertThat(t.shown()).doesNotContain("you said: wait");
      assertThat(t.open()).isTrue();
    }
  }

  @Test
  void ctrlDOnAnEmptyLineCloses_notWhileALineIsTyped() throws Exception {
    flow(Map.of());
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("ab" + CTRL_D); // with text on the line, Ctrl-D does nothing
      t.type("\u007f\u007f" + CTRL_D);
      assertThat(t.exitCode()).isZero();
    }
    assertThat(linesSeen()).isEmpty();
    assertThat(sessionEnd().path("reason").asString()).isEqualTo("ended");
  }

  @Test
  void exitOnALineCloses() throws Exception {
    flow(Map.of());
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("exit\r");
      assertThat(t.exitCode()).isZero();
    }
    assertThat(linesSeen()).isEmpty();
    JsonNode end = sessionEnd();
    assertThat(end.path("reason").asString()).isEqualTo("ended");
    assertThat(end.path("lines").asInt()).isZero();
  }

  @Test
  void theIdleLimitClosesTheSessionInWordsAndDoneSaysIdle() throws Exception {
    ShellSession.idleUnit = Duration.ofMillis(500);
    flow(Map.of("idleMinutes", 1));
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("one\r");
      t.await("you said: one\r\n> ");
      assertThat(t.await(ShellSession.idleWords(1).replace("\n", "\r\n"))).contains("Closed after 1 minute without input.");
      assertThat(t.exitCode()).isZero();
    }
    JsonNode end = sessionEnd();
    assertThat(end.path("reason").asString()).isEqualTo("idle");
    assertThat(end.path("lines").asInt()).isEqualTo(1);
  }

  @Test
  void aLineWaitingForItsAnswerIsNotIdle() throws Exception {
    ShellSession.idleUnit = Duration.ofMillis(300);
    flow(Map.of("idleMinutes", 1));
    Chat.open = new CountDownLatch(1);
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("wait\r");
      assertThat(Chat.reached.await(10, TimeUnit.SECONDS)).isTrue();
      Thread.sleep(1000); // three idle limits while the line waits
      assertThat(t.open()).isTrue();
      Chat.open.countDown();
      t.await("you said: wait\r\n> ");
      t.await("Closed after 1 minute without input.");
    }
  }

  // ---- answers

  @Test
  void aNonZeroExitCodePrintsStandardErrorAndTheSessionStaysOpen() throws Exception {
    flow(Map.of());
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("fail\r");
      t.await("it failed\r\n> ");
      t.type("still\r");
      t.await("you said: still\r\n> ");
      assertThat(t.open()).isTrue();
    }
  }

  @Test
  void noAnswerByTheDeadlineSaysSoAndTheSessionStaysOpen() throws Exception {
    flow(Map.of("deadlineSeconds", 1));
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("silent\r");
      t.await("No answer from the flow in time\r\n> ");
      t.type("ok\r");
      t.await("you said: ok\r\n> ");
      assertThat(t.open()).isTrue();
    }
  }

  @Test
  void anAnswerWhoseCloseWhenIsTrueIsPrintedThenEndsTheSessionWithItsExitCode() throws Exception {
    flow(Map.of());
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("bye\r");
      t.await("Bye!\r\n");
      assertThat(t.exitCode()).isEqualTo(4);
    }
    JsonNode end = sessionEnd();
    assertThat(end.path("reason").asString()).isEqualTo("flow");
    assertThat(end.path("lines").asInt()).isEqualTo(1);
  }

  // ---- limits

  @Test
  void aLineOverTheLimitIsRefusedInWordsAndTheSessionStaysOpen() throws Exception {
    flow(Map.of());
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("x".repeat(LineEditor.MOST_BYTES + 1) + "\r");
      t.await("That line is too long: 64 KB at most. It was not sent.\r\n> ");
      t.type("ok\r");
      t.await("you said: ok\r\n> ");
    }
    assertThat(linesSeen()).containsExactly("ok");
  }

  @Test
  void typingAheadPastTheLimitIsLeftOutInWords() throws Exception {
    flow(Map.of());
    Chat.open = new CountDownLatch(1);
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("wait\r");
      assertThat(Chat.reached.await(10, TimeUnit.SECONDS)).isTrue();
      t.type("a".repeat(ShellSession.MOST_AHEAD + 10));
      t.await("Too much typed while waiting for the answer: 64 KB at most. The rest was left out.");
      Chat.open.countDown();
      t.await("you said: wait\r\n> ");
      assertThat(t.open()).isTrue();
    }
  }

  // ---- the node

  @Test
  void theActionCloseSessionsEndsEveryOpenSessionInWords() throws Exception {
    flow(Map.of());
    try (Terminal a = terminal();
        Terminal b = terminal()) {
      a.await("> ");
      b.await("> ");
      engine.operate().perform("test", "in", "close-sessions", null, true);
      a.await("This session was closed from Modcron.");
      b.await("This session was closed from Modcron.");
      assertThat(a.exitCode()).isZero();
      assertThat(b.exitCode()).isZero();
    }
    assertThat(sessionEnd().path("reason").asString()).isEqualTo("closed");
    assertThat(sessionEnd().path("reason").asString()).isEqualTo("closed");
  }

  @Test
  void aClientThatLeavesEndsItsSessionAsLeft() throws Exception {
    flow(Map.of());
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("one\r");
      t.await("you said: one\r\n> ");
    } // the connection drops
    JsonNode end = sessionEnd();
    assertThat(end.path("reason").asString()).isEqualTo("left");
    assertThat(end.path("lines").asInt()).isEqualTo(1);
  }

  @Test
  void aCommandInInteractiveModeIsAnsweredAsInCommandsMode() throws Exception {
    flow(Map.of());
    try (ClientSession s = client.signIn(port, "builder", TestKeys.pair("ed25519"), null);
        ChannelExec ch = s.createExecChannel("fail")) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      ByteArrayOutputStream err = new ByteArrayOutputStream();
      ch.setOut(out);
      ch.setErr(err);
      ch.open().verify(Duration.ofSeconds(10));
      ch.getInvertedIn().close();
      ch.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), Duration.ofSeconds(20));
      assertThat(out.toString(StandardCharsets.UTF_8)).isEmpty();
      assertThat(err.toString(StandardCharsets.UTF_8)).isEqualTo("it failed\n");
      assertThat(ch.getExitStatus()).isEqualTo(3);
    }
    assertThat(Chat.SEEN.peek().path("command").asString()).isEqualTo("fail");
  }

  @Test
  void interactiveWithNothingWiredBackIsWarnedInTheDraftCheck() throws Exception {
    flow(Map.of("deadlineSeconds", 1), false);
    assertThat(deployed.warnings())
        .filteredOn(w -> "in".equals(w.nodeId()))
        .extracting(w -> w.message())
        .singleElement()
        .satisfies(
            m -> assertThat(m)
                .contains("Nobody answers")
                .contains("No answer from the flow in time")
                .contains("reply connector"));
  }

  // ---- a node saved before Mode

  @Test
  void aNodeSavedWithoutModeLoadsAsCommandsAndAnswersAShellWithHowToGiveACommand() throws Exception {
    var saved = Configs.build(SshIn.Config.class, Map.of("socket", "2222/tcp"));
    assertThat(saved.mode()).isEqualTo("commands");
    assertThat(saved.interactive()).isFalse();

    Map<String, Object> asSaved = new HashMap<>();
    asSaved.put("mode", null); // none in the saved config
    flow(asSaved);
    try (ClientSession s = client.signIn(port, "builder", TestKeys.pair("ed25519"), null);
        ChannelShell ch = s.createShellChannel()) {
      ch.setUsePty(false);
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      ch.setOut(out);
      ch.setErr(out);
      ch.open().verify(Duration.ofSeconds(10));
      try {
        ch.getInvertedIn().write("hello\n".getBytes(StandardCharsets.UTF_8));
        ch.getInvertedIn().flush();
      } catch (Exception e) {
        // already ended
      }
      ch.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), Duration.ofSeconds(20));
      assertThat(out.toString(StandardCharsets.UTF_8))
          .as("no session: one line on how to give a command")
          .isEqualTo(
              "This SSH In runs commands: give one, as in ssh -p "
                  + port
                  + " host 'your command'. Interactive mode (a prompt) is a setting of this node: set Mode to interactive.\n");
      assertThat(ch.getExitStatus()).isEqualTo(2);
      assertThat(Chat.SEEN).as("no session: no line sent").isEmpty();
    }
    try (ClientSession s = client.signIn(port, "builder", TestKeys.pair("ed25519"), null);
        ChannelExec ch = s.createExecChannel("hello")) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      ch.setOut(out);
      ch.open().verify(Duration.ofSeconds(10));
      ch.getInvertedIn().close();
      ch.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), Duration.ofSeconds(20));
      assertThat(out.toString(StandardCharsets.UTF_8)).isEqualTo("you said: hello\n");
      assertThat(ch.getExitStatus()).isZero();
    }
    assertThat(logs.lines(com.modcron.engine.LogQuery.all(1000)).stream().map(l -> l.text()))
        .anySatisfy(l -> assertThat(l).contains("Listening for SSH commands on"));
  }

  // ---- what a session is charged, and the node stopping

  /** The connections share's use after this many signed-in clients, measured once settled. */
  long usedWith(int clients) throws Exception {
    List<ClientSession> open = new ArrayList<>();
    try {
      for (int i = 0; i < clients; i++) open.add(client.signIn(port, "builder", TestKeys.pair("ed25519"), null));
      Thread.sleep(200);
      return share.used();
    } finally {
      for (ClientSession s : open) s.close(true);
      long end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
      while (share.openCount() > 1 && System.nanoTime() < end) Thread.sleep(20);
    }
  }

  @Test
  void eachConnectionInInteractiveModeIsChargedWhatASessionHoldsAndNoneInCommandsMode() throws Exception {
    share = new com.modcron.engine.Connections(16L << 20, 256);
    flow(Map.of());
    long interactiveEach = usedWith(2) - usedWith(1);
    engine.shutdown(Duration.ofSeconds(5));

    share = new com.modcron.engine.Connections(16L << 20, 256);
    port = TestClient.freePort();
    flow(Map.of("mode", "commands"));
    long commandsEach = usedWith(2) - usedWith(1);

    assertThat(commandsEach).as("a connection in Commands mode").isPositive();
    assertThat(interactiveEach - commandsEach)
        .as("what a session holds, charged with each connection in Interactive mode")
        .isEqualTo(ShellSession.HELD_BYTES)
        // at least the line being typed and what is typed ahead, whatever the constant says
        .isGreaterThanOrEqualTo(LineEditor.MOST_BYTES + ShellSession.MOST_AHEAD);
  }

  @Test
  void limitTestALineWithNoRoomInWorkingMemoryIsRefusedInWordsAndTheSessionStaysOpen() throws Exception {
    // working memory one byte short of what a line at the limit is counted at; shorter lines fit
    long line = com.modcron.node.MemoryEstimate.text(LineEditor.MOST_BYTES)
        + com.modcron.node.MemoryEstimate.bytes(2L * LineEditor.MOST_BYTES);
    workBytes = line - 1;
    flow(Map.of());
    try (Terminal t = terminal()) {
      t.await("> ");
      t.type("x".repeat(LineEditor.MOST_BYTES) + "\r");
      t.await("busy, try again shortly: the server is short of working memory for this line now\r\n> ");
      t.type("ok\r");
      t.await("you said: ok\r\n> ");
      assertThat(t.open()).isTrue();
    }
    assertThat(linesSeen()).containsExactly("ok");
  }

  @Test
  void stoppingTheNodeCutsItsSessionsOffAndTheNodeLogSaysEachEnded() throws Exception {
    flow(Map.of());
    try (Terminal a = terminal();
        Terminal b = terminal()) {
      a.await("> ");
      b.await("> ");
      a.type("one\r");
      a.await("you said: one\r\n> ");
      // the server closes the node's connections, then stops the node
      engine.operate().perform("test", "in", "disable", null, true);
      a.exitCode();
      b.exitCode();
      assertThat(a.open()).isFalse();
      assertThat(b.open()).isFalse();
    }
    long end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
    List<String> ended = List.of();
    while (System.nanoTime() < end) {
      ended =
          logs.lines(com.modcron.engine.LogQuery.all(10_000)).stream()
              .map(l -> l.text())
              .filter(l -> l.startsWith("Session ssh-") && l.contains(" ended ("))
              .toList();
      if (ended.size() == 2) break;
      Thread.sleep(20);
    }
    assertThat(ended).as("one line per session in the node log").hasSize(2);
  }
}
