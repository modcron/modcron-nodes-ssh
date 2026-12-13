// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.modcron.engine.Engine;
import com.modcron.engine.configuration.DraftProblem;
import com.modcron.engine.configuration.Flow;
import com.modcron.engine.spi.InMemoryConfigurationRepository;
import com.modcron.node.Message;
import com.modcron.node.NoConfig;
import com.modcron.node.NodeHost;
import com.modcron.node.NodeType;
import com.modcron.node.Outputs;
import com.modcron.node.ProcessNode;
import com.modcron.node.Severity;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * The SSH Response node is gone. A flow saved with it, deployed by the previous version, comes up
 * on this one with the node not started: the engine says so in a warning that names the way to
 * answer instead, and it does not stop other changes from deploying. A node of that type that is
 * new or changed is refused.
 */
class SshResponseRemovedTest {

  /** The node as the previous version had it, only to make the saved flow. */
  @NodeType(id = "ssh-response", name = "SSH Response")
  public static class Old implements ProcessNode<NoConfig> {
    @Override
    public Outputs onMessage(Message in, NodeHost<NoConfig> host) {
      return Outputs.to("out", in);
    }
  }

  final InMemoryConfigurationRepository repo = new InMemoryConfigurationRepository();
  final List<Engine> engines = new ArrayList<>();

  @AfterEach
  void stop() {
    engines.forEach(Engine::close);
  }

  Engine engine(Class<?>... more) {
    var types = new ArrayList<Class<?>>(List.of(TestFlow.Sink.class));
    types.addAll(List.of(more));
    Engine e =
        Engine.builder()
            .classPathNodeTypes(false)
            .nodeTypes(types.toArray(Class<?>[]::new))
            .configurationRepository(repo)
            .build();
    e.start();
    engines.add(e);
    return e;
  }

  static Flow flow(Object responseConfig) {
    var nodes =
        List.of(
            TestFlow.node("r", "ssh-response", responseConfig),
            TestFlow.node("s", "ssh-test-sink", Map.of("key", "removed")));
    return new Flow(
        "f", "default", "f", "", nodes, List.of(TestFlow.wire("r", "out", "s")), List.of());
  }

  /** Deployed by the previous version, then started on this one. */
  Engine upgraded() {
    Engine before = engine(Old.class);
    before.configure().putFlow(flow(Map.of()));
    before.configure().deploy("test");
    before.shutdown(java.time.Duration.ZERO);
    engines.remove(before);
    return engine();
  }

  static List<DraftProblem> about(List<DraftProblem> problems, String nodeId) {
    return problems.stream().filter(p -> nodeId.equals(p.nodeId())).toList();
  }

  @Test
  void theSavedFlowComesUpWithAWarningThatNamesTheWayToAnswerAndOtherChangesDeploy() {
    Engine e = upgraded();
    var check = e.configure().check();
    assertThat(check.ok()).isTrue();
    assertThat(about(check.problems(), "r"))
        .singleElement()
        .satisfies(
            p -> {
              assertThat(p.severity()).isEqualTo(Severity.WARNING);
              // the engine's sentence: what it says, not every word of it
              assertThat(p.message())
                  .contains("r is not started")
                  .contains("'ssh-response'")
                  .contains("not installed")
                  .contains("reply connector of SSH In");
            });
    // a change to another flow deploys; the old node stays as it was
    e.configure()
        .putFlow(
            new Flow(
                "g",
                "default",
                "g",
                "",
                List.of(TestFlow.node("o", "ssh-test-sink", Map.of("key", "other"))),
                List.of(),
                List.of()));
    e.configure().deploy("test");
  }

  @Test
  void aNodeOfTheTypeThatIsNewOrChangedIsRefusedAtTheDraftCheckAndAtDeploy() {
    Engine e = upgraded();
    e.configure().putFlow(flow(Map.of("x", 1))); // changed: its config
    var refused = about(e.configure().check().problems(), "r");
    assertThat(refused).extracting(DraftProblem::severity).containsExactly(Severity.ERROR);
    assertThat(refused.getFirst().message())
        .contains("'ssh-response'")
        .contains("not installed")
        .contains("reply connector of SSH In");
    assertThatThrownBy(() -> e.configure().deploy("test")).isInstanceOf(RuntimeException.class);
  }

  @Test
  void nothingElseInTheCodeNamesTheRemovedType() throws IOException {
    String self = "SshResponseRemovedTest.java";
    for (String root : List.of("src/main", "src/test")) {
      Path start = Path.of(root);
      if (!Files.exists(start)) continue;
      try (Stream<Path> files = Files.walk(start)) {
        for (Path f : files.filter(Files::isRegularFile).toList()) {
          if (f.getFileName().toString().equals(self)) continue;
          String text =
              new String(Files.readAllBytes(f), java.nio.charset.StandardCharsets.ISO_8859_1);
          assertThat(text)
              .as(f.toString())
              .doesNotContain("ssh-response")
              .doesNotContain("SSH Response")
              .doesNotContain("SshResponse");
        }
      }
    }
  }
}
