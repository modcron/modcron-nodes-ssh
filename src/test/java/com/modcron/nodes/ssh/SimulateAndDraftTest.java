// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.engine.NodeTester;
import com.modcron.engine.SimulationResult;
import com.modcron.node.Configs;
import com.modcron.node.DraftView;
import com.modcron.node.Problem;
import com.modcron.testing.TestServices;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/**
 * Simulate does no remote work and says what would run or move; the draft check warns when a
 * message from outside decides the command or the path.
 */
class SimulateAndDraftTest {
  TestServer server;

  @BeforeEach
  void up() throws Exception {
    server = new TestServer(TestServer.tempFolder("files"));
  }

  @AfterEach
  void down() throws Exception {
    server.close();
  }

  SimulationResult simulate(Class<?> type, String config, String payload) {
    return NodeTester.of(type)
        .setUp(new TestServices().service("box", server.withPassword()))
        .run(config, payload);
  }

  @Test
  void simulatingSshCommandSendsNothingAndSaysWhatWouldRun() {
    SimulationResult r =
        simulate(
            SshCommand.class,
            "{\"service\": \"box\", \"command\": \"echo {{payload.w}}\", \"stdinPath\": \"payload.in\"}",
            "{\"w\": \"hi\", \"in\": \"abc\"}");
    assertThat(r.error()).isNull();
    JsonNode p = r.outputs().getFirst().message().payload();
    assertThat(p.path("simulated").asBoolean()).isTrue();
    assertThat(p.path("wouldRun").asString()).isEqualTo("echo hi");
    assertThat(p.path("on").asString()).isEqualTo("alice@127.0.0.1:" + server.port());
    assertThat(p.path("stdinBytes").asInt()).isEqualTo(3);
    assertThat(r.logLines().toString()).contains("Simulated: would run echo hi on alice@127.0.0.1:");
    assertThat(server.commands).isEmpty();
    assertThat(server.signIns.get()).isZero();
    assertThat(server.sessions()).isZero();
  }

  @Test
  void simulatingSftpSaysThePathModeAndSize() {
    SimulationResult r =
        simulate(
            Sftp.class,
            "{\"service\": \"box\", \"operation\": \"write\", \"path\": \"/in/{{payload.n}}\","
                + " \"content\": \"payload.body\", \"mode\": \"append\"}",
            "{\"n\": \"a.txt\", \"body\": \"12345\"}");
    assertThat(r.error()).isNull();
    JsonNode p = r.outputs().getFirst().message().payload();
    assertThat(p.path("operation").asString()).isEqualTo("write");
    assertThat(p.path("path").asString()).isEqualTo("/in/a.txt");
    assertThat(p.path("mode").asString()).isEqualTo("append");
    assertThat(p.path("size").asLong()).isEqualTo(5);
    assertThat(r.logLines().toString()).contains("Simulated: would write /in/a.txt (append, 5 bytes)");
    assertThat(server.sessions()).isZero();
    assertThat(server.signIns.get()).isZero();

    SimulationResult rn =
        simulate(
            Sftp.class,
            "{\"service\": \"box\", \"operation\": \"rename\", \"path\": \"/a\", \"to\": \"/b\"}",
            "{}");
    assertThat(rn.logLines().toString()).contains("Simulated: would rename /a to /b");
    assertThat(server.sessions()).isZero();
  }

  @Test
  void aServerWithoutPluginDataIsNotTakenForSimulate() throws Exception {
    // plugin data refused with a plain NodeError (no folder), not NotWhenSimulating: a real run
    SshService pinned =
        new SshService(
            "127.0.0.1", server.port(), TestServer.USER, null, null, TestServer.PASSWORD, false, server.fingerprint(), false);
    try (var h =
        com.modcron.testing.NodeHarness.of(SshCommand.class)
            .service("box", pinned)
            .config(Map.of("service", "box", "command", "echo real"))
            .start()) {
      h.send("{}");
      JsonNode p = h.next("out").payload();
      assertThat(p.has("simulated")).isFalse();
      assertThat(p.path("stdout").asString()).isEqualTo("real\n");
      assertThat(server.commands).containsExactly("echo real");
    }
  }

  // ---- the draft check

  static DraftView draftWithUpstream(List<String> triggers) {
    return new DraftView() {
      @Override
      public boolean reachableDownstream(String nodeTypeId) {
        return false;
      }

      @Override
      public boolean reachableUpstream(String nodeTypeId) {
        return false;
      }

      @Override
      public List<String> outsideInputTriggersUpstream() {
        return triggers;
      }

      @Override
      public boolean secretExists(String name) {
        return true;
      }

      @Override
      public boolean variableExists(String name) {
        return true;
      }

      @Override
      public boolean outputWired(String output) {
        return false;
      }
    };
  }

  @Test
  void aCommandFromAMessageBehindAnOutsideTriggerIsWarned() {
    var c = Configs.build(SshCommand.Config.class, Map.of("service", "prod", "command", "{{payload.command}}"));
    List<Problem> p = new SshCommand().validate(c, draftWithUpstream(List.of("Webhook")));
    assertThat(p).hasSize(1);
    assertThat(p.getFirst().severity()).isEqualTo(com.modcron.node.Severity.WARNING);
    assertThat(p.getFirst().field()).isEqualTo("command");
    assertThat(p.getFirst().message())
        .contains("A message decides what runs on the SSH server of service 'prod'")
        .contains("Webhook");
    // a fixed command, or no outside trigger: no warning
    var fixed = Configs.build(SshCommand.Config.class, Map.of("service", "prod", "command", "uptime"));
    assertThat(new SshCommand().validate(fixed, draftWithUpstream(List.of("Webhook")))).isEmpty();
    assertThat(new SshCommand().validate(c, draftWithUpstream(List.of()))).isEmpty();
  }

  @Test
  void anSftpPathOrToFromAMessageBehindAnOutsideTriggerIsWarned() {
    var c =
        Configs.build(
            Sftp.Config.class,
            Map.of("service", "s", "operation", "rename", "path", "/in/{{payload.a}}", "to", "/out/{{payload.b}}"));
    List<Problem> p = new Sftp().validate(c, draftWithUpstream(List.of("MQTT In")));
    assertThat(p).extracting(Problem::field).containsExactlyInAnyOrder("path", "to");
    assertThat(p).allSatisfy(x -> assertThat(x.severity()).isEqualTo(com.modcron.node.Severity.WARNING));
    assertThat(p.getFirst().message()).contains("A message decides which file is touched");
  }

  @Test
  void theDraftCheckRefusesBadSettingsInWords() {
    var c =
        Configs.build(
            SshCommand.Config.class,
            Map.of("service", "s", "command", "x", "outputCapMib", 17, "timeLimitSeconds", 0, "encoding", "nope-8"));
    assertThat(new SshCommand().validate(c, draftWithUpstream(List.of())))
        .extracting(Problem::field)
        .containsExactlyInAnyOrder("outputCapMib", "timeLimitSeconds", "encoding");
    var s = Configs.build(Sftp.Config.class, Map.of("service", "s", "operation", "read", "path", "/a", "sizeLimitMib", 257));
    assertThat(new Sftp().validate(s, draftWithUpstream(List.of())))
        .extracting(Problem::field)
        .containsExactly("sizeLimitMib");
  }

  @Test
  void bothNodeTypesDeclareOneSshConnectionPerServiceSetting() {
    SshService svc = server.withPassword();
    var cmd = Configs.build(SshCommand.Config.class, Map.of("service", "box", "command", "x"));
    var ftp = Configs.build(Sftp.Config.class, Map.of("service", "box", "path", "/x"));
    var needs = new SshCommand().connections(cmd, viewOf(svc));
    assertThat(needs).hasSize(1);
    assertThat(needs).isEqualTo(new Sftp().connections(ftp, viewOf(svc)));
    var need = needs.getFirst();
    assertThat(need.what()).isEqualTo("ssh");
    assertThat(need.key()).doesNotContain(TestServer.PASSWORD).doesNotContain("alice");
    // keyed with a secret of the running plugin, not a plain hash a guessed password could be
    // tested against; stable while it runs
    assertThat(need.key()).isNotEqualTo(SshConnections.sha256(TestServer.PASSWORD));
    assertThat(new SshCommand().connections(cmd, viewOf(svc)).getFirst().key()).isEqualTo(need.key());
    assertThat(SshConnections.keyed("a", "bc")).isNotEqualTo(SshConnections.keyed("ab", "c"));
    // another password is another SSH connection
    SshService other = server.service(null, null, "another");
    assertThat(new SshCommand().connections(cmd, viewOf(other)).getFirst().key()).isNotEqualTo(need.key());
    // a missing service: no need (the draft check reports it)
    assertThat(new SshCommand().connections(cmd, com.modcron.node.ServiceView.NONE)).isEmpty();
  }

  static com.modcron.node.ServiceView viewOf(SshService s) {
    return new com.modcron.node.ServiceView() {
      @Override
      public <S extends Record> S service(String name, Class<S> type) {
        return type.isInstance(s) ? type.cast(s) : null;
      }
    };
  }

  @Test
  void aNodeWithNoServiceGetsOneLineAboutItFromTheDraftCheck() {
    for (Class<? extends com.modcron.node.ProcessNode<?>> type : List.of(SshCommand.class, Sftp.class)) {
      Throwable refused =
          org.assertj.core.api.Assertions.catchThrowable(
              () -> com.modcron.testing.NodeHarness.of(type).config(Map.of("service", "", "command", "ls", "operation", "list", "path", "/")).start());
      String said = String.valueOf(refused == null ? null : refused.getMessage());
      // the server's own line only: the node adds no second "Choose … service" of its own
      assertThat(said.split("Choose an? ", -1)).as(type.getSimpleName() + ": " + said).hasSize(2);
    }
  }

  @Test
  void anErrorWithNoWordsIsNeverSaidAsAJavaClassName() {
    assertThat(Words.ofConnect(new IllegalStateException(), java.time.Duration.ofSeconds(5)))
        .isEqualTo("the SSH connection failed: an unexpected error");
  }
}
