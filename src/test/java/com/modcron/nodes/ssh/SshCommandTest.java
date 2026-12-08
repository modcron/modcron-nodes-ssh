// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.node.Message;
import com.modcron.testing.NodeHarness;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** SSH Command: exit codes, standard error, the output cap, the time limit, standard input. */
class SshCommandTest {
  TestServer server;
  Path data;
  long unit;

  @BeforeEach
  void up() throws Exception {
    unit = SshConnections.unitMillis;
    SshConnections.unitMillis = 50;
    server = new TestServer(TestServer.tempFolder("files"));
    data = TestServer.tempFolder("data");
  }

  @AfterEach
  void down() throws Exception {
    SshConnections.unitMillis = unit;
    server.close();
  }

  NodeHarness command(Map<String, Object> config) {
    Map<String, Object> c = new HashMap<>(config);
    c.put("service", "box");
    return NodeHarness.of(SshCommand.class)
        .service("box", server.withPassword())
        .pluginData(data)
        .config(c)
        .start();
  }

  @Test
  void theResultHasTheExitCodeOutputAndDuration() throws Exception {
    try (NodeHarness h = command(Map.of("command", "echo hello world"))) {
      h.send("{\"keep\": 1}");
      Message out = h.next("out");
      var r = out.payload();
      assertThat(r.path("exitCode").asInt()).isZero();
      assertThat(r.path("stdout").asString()).isEqualTo("hello world\n");
      assertThat(r.path("stderr").asString()).isEmpty();
      assertThat(r.path("stdoutCut").asBoolean()).isFalse();
      assertThat(r.path("stderrCut").asBoolean()).isFalse();
      assertThat(r.has("durationMs")).isTrue();
    }
  }

  @Test
  void aResultPathKeepsTheRestOfThePayload() throws Exception {
    try (NodeHarness h = command(Map.of("command", "echo {{payload.word}}", "resultPath", "payload.ran"))) {
      h.send("{\"word\": \"tea\"}");
      var p = h.next("out").payload();
      assertThat(p.path("word").asString()).isEqualTo("tea");
      assertThat(p.path("ran").path("stdout").asString()).isEqualTo("tea\n");
      assertThat(server.commands).containsExactly("echo tea");
    }
  }

  @Test
  void aNonZeroExitIsAnOrdinaryResultByDefault() throws Exception {
    try (NodeHarness h = command(Map.of("command", "fail 3 it broke"))) {
      h.send("{}");
      var r = h.next("out").payload();
      assertThat(r.path("exitCode").asInt()).isEqualTo(3);
      assertThat(r.path("stderr").asString()).isEqualTo("it broke\n");
    }
  }

  @Test
  void aNonZeroExitCanBeAnErrorWithTheCodeAndTheLastLinesOfStandardError() throws Exception {
    try (NodeHarness h = command(Map.of("command", "fail 2 disk full", "nonZeroIsError", true))) {
      h.send("{}");
      Message err = h.nextError();
      assertThat(err.error().what())
          .contains("exited with code 2 on alice@127.0.0.1:" + server.port())
          .contains("Standard error ends: disk full");
      // the result travels with the error
      assertThat(err.payload().path("exitCode").asInt()).isEqualTo(2);
      assertThat(server.commands).containsExactly("fail 2 disk full");
    }
  }

  @Test
  void standardInputComesFromAPathInTheMessage() throws Exception {
    try (NodeHarness h = command(Map.of("command", "cat", "stdinPath", "payload.text"))) {
      h.send("{\"text\": \"line one\\nline two\\n\"}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("line one\nline two\n");
    }
  }

  @Test
  void withoutStandardInputACommandReadingItEndsAtOnce() throws Exception {
    try (NodeHarness h = command(Map.of("command", "cat", "timeLimitSeconds", 5))) {
      h.send("{}");
      var r = h.next("out").payload();
      assertThat(r.path("exitCode").asInt()).isZero();
      assertThat(r.path("stdout").asString()).isEmpty();
    }
  }

  @Test
  void limitTestOutputPastTheCapIsCutAndSaid() throws Exception {
    try (NodeHarness h = command(Map.of("command", "big 3000000"))) {
      h.send("{}");
      var r = h.next("out", Duration.ofSeconds(30)).payload();
      assertThat(r.path("stdout").asString()).hasSize(1 << 20);
      assertThat(r.path("stdoutCut").asBoolean()).isTrue();
      assertThat(r.path("stderrCut").asBoolean()).isFalse();
      assertThat(r.path("exitCode").asInt()).isZero(); // the command ran to its end
    }
  }

  @Test
  void limitTestStandardErrorHasItsOwnCap() throws Exception {
    try (NodeHarness h = command(Map.of("command", "big 2500000 err", "outputCapMib", 2))) {
      h.send("{}");
      var r = h.next("out", Duration.ofSeconds(30)).payload();
      assertThat(r.path("stderr").asString()).hasSize(2 << 20);
      assertThat(r.path("stderrCut").asBoolean()).isTrue();
      assertThat(r.path("stdoutCut").asBoolean()).isFalse();
    }
  }

  @Test
  void limitTestACutInTheMiddleOfACharacterLeavesItOut() throws Exception {
    // 'é' is two bytes; a cap of 1 MiB after an odd number of bytes would split one
    try (NodeHarness h = command(Map.of("command", "big 1048577 utf8"))) {
      h.send("{}");
      String out = h.next("out", Duration.ofSeconds(30)).payload().path("stdout").asString();
      assertThat(out).doesNotContain("\uFFFD");
      assertThat(out).hasSize((1 << 20) / 2);
    }
  }

  @Test
  void limitTestTheTimeLimitClosesTheChannelAndSaysSoAndNothingIsSentAgain() throws Exception {
    try (NodeHarness h = command(Map.of("command", "sleep 20000", "timeLimitSeconds", 1))) {
      long t0 = System.nanoTime();
      h.send("{}");
      Message err = h.nextError();
      assertThat(Duration.ofNanos(System.nanoTime() - t0)).isLessThan(Duration.ofSeconds(8));
      assertThat(err.error().what())
          .contains("did not finish within 1 s")
          .contains("its SSH channel was closed")
          .contains("not sent again");
      h.expectNothing(Duration.ofMillis(500));
      assertThat(server.commands).containsExactly("sleep 20000");
    }
  }

  @Test
  void aConnectionLostWhileTheCommandRunsIsNeverSentAgain() throws Exception {
    try (NodeHarness h = command(Map.of("command", "sleep 3000", "timeLimitSeconds", 30))) {
      h.send("{}");
      long end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
      while (server.commands.isEmpty() && System.nanoTime() < end) Thread.sleep(10);
      server.dropAll();
      Message err = h.nextError();
      assertThat(err.error().what()).contains("not sent again");
      h.expectNothing(Duration.ofMillis(800));
      assertThat(server.commands).containsExactly("sleep 3000");
      // the next message goes on a new connection, and runs once
      h.send("{}");
      assertThat(h.next("out", Duration.ofSeconds(20)).payload().path("exitCode").asInt()).isZero();
      assertThat(server.commands).containsExactly("sleep 3000", "sleep 3000");
    }
  }

  @Test
  void anUnknownCommandIsAnOrdinaryResult() throws Exception {
    try (NodeHarness h = command(Map.of("command", "nonsense"))) {
      h.send("{}");
      var r = h.next("out").payload();
      assertThat(r.path("exitCode").asInt()).isEqualTo(127);
      assertThat(r.path("stderr").asString()).contains("unknown command");
    }
  }

  @Test
  void anEmptyCommandAfterTheTemplateIsRefusedAndNothingIsSent() throws Exception {
    try (NodeHarness h = command(Map.of("command", "{{payload.cmd}}"))) {
      h.send("{}");
      assertThat(h.nextError().error().what()).contains("command is empty");
      assertThat(server.commands).isEmpty();
    }
  }
}
