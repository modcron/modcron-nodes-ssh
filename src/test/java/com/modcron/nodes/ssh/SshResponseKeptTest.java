// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.engine.Engine;
import com.modcron.engine.configuration.Connection;
import com.modcron.engine.configuration.Flow;
import com.modcron.engine.configuration.Node;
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
import java.util.List;
import java.util.Map;
import org.apache.sshd.client.channel.ChannelExec;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * SSH Response is kept for old flows: it is not offered for new nodes, a node of it has a quiet hint
 * that says what answers now, and a saved flow with it still answers its clients. These are the
 * tests SSH Response had when SSH In answered through it alone: a command answered, its input, the
 * deadline, a caller gone.
 */
class SshResponseKeptTest {
  TestClient client;
  int port;
  Engine engine;

  /** Answers "you said: <command>" (and the input, if any), or waits when the command is "wait". */
  @NodeType(id = "ssh-test-echo", name = "Echo")
  public static class Echo implements ProcessNode<Echo.Config> {
    public record Config(@Field String note) {}

    @Override
    public Outputs onMessage(Message in, NodeHost<Config> host) throws Exception {
      String cmd = in.payload().path("command").asString();
      if (cmd.equals("wait")) Thread.sleep(1500);
      var p = in.payload().deepCopy();
      ((tools.jackson.databind.node.ObjectNode) p)
          .put("stdout", "you said: " + cmd + (in.payload().has("stdin") ? " / " + in.payload().path("stdin").asString() : "") + "\n")
          .put("stderr", cmd.startsWith("fail") ? "it failed\n" : "")
          .put("code", cmd.startsWith("fail") ? 3 : 0);
      return Outputs.to("out", in.withPayload(p));
    }
  }

  @BeforeEach
  void up() throws Exception {
    client = new TestClient();
    port = TestClient.freePort();
  }

  @AfterEach
  void down() {
    client.close();
    if (engine != null) engine.shutdown(Duration.ofSeconds(5));
  }

  void flow(int deadlineSeconds) throws Exception {
    flow(deadlineSeconds, 0);
  }

  void flow(int deadlineSeconds, long workBytes) throws Exception {
    var b =
        Engine.builder()
            .classPathNodeTypes(false)
            .nodeTypes(SshIn.class, SshResponse.class, Echo.class, TestFlow.Sink.class)
            .ownSecrets(new com.modcron.engine.spi.OwnSecretsStore.InMemory())
            .socketsAnyPort(true, "127.0.0.1", Map.of());
    if (workBytes > 0) b.workBytes(workBytes, Long.MAX_VALUE / 4); // nothing larger given alone
    engine = b.build();
    engine.start();
    List<Node> nodes = new ArrayList<>();
    nodes.add(TestFlow.node("in", "ssh-in", Map.of("socket", port + "/tcp", "allowedKeys", TestKeys.publicLine("ed25519"), "deadlineSeconds", deadlineSeconds, "largestInputKib", 4096)));
    nodes.add(TestFlow.node("echo", "ssh-test-echo", Map.of()));
    nodes.add(TestFlow.node("resp", "ssh-response", Map.of("exitCodePath", "payload.code")));
    nodes.add(TestFlow.node("err", "ssh-test-sink", Map.of("key", "ssh-in-test-error-" + port)));
    nodes.add(TestFlow.node("done", "ssh-test-sink", Map.of("key", "ssh-in-test-done-" + port)));
    List<Connection> wires =
        List.of(
            TestFlow.wire("in", "out", "echo"),
            TestFlow.wire("echo", "out", "resp"),
            TestFlow.wire("resp", "error", "err"),
            TestFlow.wire("in", "done", "done"));
    String ns = engine.configure().draft().configuration().namespaces().getFirst().id();
    engine.configure().putFlow(new Flow("f", ns, "f", "", nodes, wires, List.of()));
    engine.configure().deploy("test");
    long end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
    while (System.nanoTime() < end) {
      try (var s = new java.net.Socket("127.0.0.1", port)) {
        return;
      } catch (java.io.IOException e) {
        Thread.sleep(20);
      }
    }
    throw new AssertionError(
        "SSH In did not listen: "
            + engine.operate().log(new com.modcron.engine.LogQuery(null, null, null, "in", null, 20, null)));
  }

  /** Runs a command; its output, error and exit code. */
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
        // the server answered (a refusal) and closed the channel before all the input was sent
      }
      ch.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), Duration.ofSeconds(20));
      return new Ran(out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8), ch.getExitStatus());
    }
  }

  @Test
  void aCommandStartsAFlowAndSshResponseAnswersIt() throws Exception {
    flow(60);
    Ran r = run("print report", null);
    assertThat(r.out()).isEqualTo("you said: print report\n");
    assertThat(r.code()).isZero();
    Ran f = run("fail now", null);
    assertThat(f.err()).isEqualTo("it failed\n");
    assertThat(f.code()).isEqualTo(3);
  }

  @Test
  void standardInputIsPassedOn() throws Exception {
    flow(60);
    Ran r = run("upper", "some text");
    assertThat(r.out()).isEqualTo("you said: upper / some text\n");
  }

  @Test
  void limitTestWithoutAnAnswerByTheDeadlineTheClientGets124AndTheLateAnswerGoesToTheErrorOutput()
      throws Exception {
    flow(1);
    Ran r = run("wait", null);
    assertThat(r.code()).isEqualTo(124);
    assertThat(r.err()).isEqualTo("No answer from the flow in time\n");
    Message late = TestFlow.Sink.of("ssh-in-test-error-" + port).poll(10, java.util.concurrent.TimeUnit.SECONDS);
    assertThat(late).isNotNull();
    assertThat(late.error().what()).contains("The caller is gone");
  }

  @Test
  void limitTestInputWithNoRoomInWorkingMemoryIsRefusedInWordsWithExitCode75() throws Exception {
    Duration waited = SftpIn.waitForMemory;
    SftpIn.waitForMemory = Duration.ofMillis(200);
    try {
      flow(60, 256 * 1024); // working memory of 256 KiB: 1 MiB of input has no room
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
  void theTypeIsNotOfferedForNewNodesAndSaysWhatReplacesIt() throws Exception {
    flow(60);
    var types = engine.monitor().nodeTypes();
    var info = types.stream().filter(t -> t.id().equals("ssh-response")).findFirst().orElseThrow();
    assertThat(info.palette()).isFalse();
    assertThat(info.replacedBy()).isEqualTo("ssh-in");
    assertThat(info.description())
        .startsWith("Kept for old flows: answer through the reply connector of SSH In instead.");
    var in = types.stream().filter(t -> t.id().equals("ssh-in")).findFirst().orElseThrow();
    assertThat(in.palette()).isTrue();
  }

  @Test
  void aNodeOfItHasOneQuietHintAndNoErrorOrWarningAndTheClientIsStillAnswered() throws Exception {
    flow(60);
    var check = engine.configure().check();
    assertThat(check.problems().stream().filter(p -> p.severity().name().equals("ERROR")).toList()).isEmpty();
    assertThat(check.problems().stream().filter(p -> p.message().contains("Nobody answers")).toList())
        .as("the draft check sees the command answered by SSH Response")
        .isEmpty();
    assertThat(check.hints().stream().filter(h -> h.rule().equals("replaced-type")).toList())
        .singleElement()
        .satisfies(
            h -> {
              assertThat(h.nodeId()).isEqualTo("resp");
              assertThat(h.might()).isFalse();
              assertThat(h.message()).contains("'SSH Response', kept for old flows and replaced by 'SSH In'");
            });
    assertThat(run("print report", null).out()).isEqualTo("you said: print report\n");
  }

  @Test
  void anAnswerThroughItForgetsTheSessionAndAnotherCommandIsAnswered() throws Exception {
    flow(60);
    assertThat(run("print report", null).code()).isZero();
    assertThat(SshIn.WAITING).isEmpty();
    assertThat(SshIn.waitingNow()).isZero();
    assertThat(run("print again", null).out()).isEqualTo("you said: print again\n");
  }

  @Test
  void twoClientsAtOnceEachGetTheirOwnAnswerBySession() throws Exception {
    flow(60);
    var pool = java.util.concurrent.Executors.newFixedThreadPool(2);
    try {
      // "wait" is answered 1.5 s later, "quick" at once: the answers cross in time, not in client
      var slow = pool.submit(() -> run("wait", null));
      Thread.sleep(300);
      var quick = pool.submit(() -> run("quick", null));
      assertThat(quick.get(20, java.util.concurrent.TimeUnit.SECONDS).out()).isEqualTo("you said: quick\n");
      assertThat(slow.get(20, java.util.concurrent.TimeUnit.SECONDS).out()).isEqualTo("you said: wait\n");
    } finally {
      pool.shutdownNow();
    }
    assertThat(SshIn.WAITING).isEmpty();
  }

  @Test
  void anAnswerThroughItEndsTheEnginesHoldAtOnceNotAtTheDeadline() throws Exception {
    flow(60); // a deadline of a minute: a hold kept to the deadline would end a minute later
    long t0 = System.nanoTime();
    assertThat(run("print report", null).code()).isZero();
    Message done = TestFlow.Sink.of("ssh-in-test-done-" + port).poll(10, java.util.concurrent.TimeUnit.SECONDS);
    assertThat(done).as("done, once the command was answered").isNotNull();
    assertThat(done.payload().path("ended").asString()).isEqualTo("answered-earlier");
    assertThat(Duration.ofNanos(System.nanoTime() - t0)).isLessThan(Duration.ofSeconds(20));
  }
}
