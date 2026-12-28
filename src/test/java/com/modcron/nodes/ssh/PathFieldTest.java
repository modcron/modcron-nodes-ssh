// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.node.Configs;
import com.modcron.node.Problem;
import com.modcron.testing.NodeHarness;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.json.JsonMapper;

/**
 * Guards against a name in a message that leads out of the folder a path setting names: "../x" in
 * /srv/in/{{payload.name}} once wrote, moved and made folders in /srv.
 */
class PathFieldTest {
  TestServer server;
  Path files;

  @BeforeEach
  void up() throws Exception {
    files = TestServer.tempFolder("files");
    Files.createDirectories(files.resolve("srv/in/a"));
    Files.writeString(files.resolve("src.txt"), "s");
    server = new TestServer(files);
  }

  @AfterEach
  void down() throws Exception {
    server.close();
  }

  NodeHarness sftp(String operation, String path, String to, boolean simulating) throws Exception {
    Map<String, Object> c = new HashMap<>(Map.of("service", "box", "operation", operation, "path", path));
    if (to != null) c.put("to", to);
    if (operation.equals("mkdir")) c.put("parents", true);
    return NodeHarness.of(Sftp.class)
        .service("box", server.withPassword())
        .pluginData(TestServer.tempFolder("data"))
        .config(c)
        .simulating(simulating)
        .start();
  }

  static String named(String name) {
    return JsonMapper.builder().build().writeValueAsString(Map.of("name", name));
  }

  List<String> tree() throws Exception {
    try (Stream<Path> all = Files.walk(files)) {
      return all.map(p -> files.relativize(p).toString()).sorted().toList();
    }
  }

  @ParameterizedTest(name = "{0} of {1}")
  @CsvSource({
    "write, ../x", "write, a/../../x", "write, C:\\x", "write, C:/x", "write, Z:/x", "write, d:\\x", "write, //host/x", "write, \\\\host\\x", "write, ..\\x", "write, ..",
    "rename, ../x", "rename, a/../../x", "rename, C:\\x",
    "mkdir, ../x", "mkdir, a/../../x", "mkdir, C:\\x",
    "read, ../../src.txt", "list, ../..", "delete, ../../src.txt"
  })
  void aNameFromTheMessageThatLeadsOutOfTheFolderIsRefusedAndNothingChanges(String operation, String name)
      throws Exception {
    List<String> before = tree();
    boolean rename = operation.equals("rename");
    String in = "/srv/in/{{payload.name}}";
    try (NodeHarness h = sftp(operation, rename ? "/src.txt" : in, rename ? in : null, false)) {
      h.send(named(name));
      assertThat(h.nextError().error().what())
          .startsWith((rename ? "To" : "Path") + " is refused")
          .contains("{{payload.name}}")
          .contains("Nothing was sent");
    }
    assertThat(tree()).isEqualTo(before);
  }

  @Test
  void dotsTheAuthorTypedInTheSettingStillWork() throws Exception {
    try (NodeHarness h = sftp("write", "/srv/in/../{{payload.name}}", null, false)) {
      h.send(named("x.txt"));
      h.next("out", Duration.ofSeconds(30));
    }
    assertThat(files.resolve("srv/x.txt")).exists();
  }

  @Test
  void aNameWithALeadingSlashStaysUnderTheFolderInTheSetting() throws Exception {
    Files.createDirectories(files.resolve("srv/in/etc"));
    try (NodeHarness h = sftp("write", "/srv/in/{{payload.name}}", null, false)) {
      h.send(named("/etc/x"));
      h.next("out", Duration.ofSeconds(30));
    }
    assertThat(files.resolve("srv/in/etc/x")).exists();
    assertThat(files.resolve("etc")).doesNotExist();
  }

  @ParameterizedTest(name = "with ''{0}''")
  @CsvSource({"''", "'  '"})
  void aSettingThatIsEmptyOnceFilledInIsRefusedInWords(String name) throws Exception {
    try (NodeHarness h = sftp("write", "{{payload.name}}", null, true)) {
      h.send(named(name));
      assertThat(h.nextError().error().what()).isEqualTo("Path is empty once the message is filled in.");
    }
  }

  /** What a setting becomes, without a server: a simulated write says its path. */
  @ParameterizedTest(name = "{0} with {1}")
  @CsvSource({
    "{{payload.name}}, /in/a.csv, /in/a.csv",
    "{{payload.name}}.done, /in/a.csv, /in/a.csv.done",
    "{{payload.name}}, C:/in/a.csv, C:/in/a.csv",
    "{{payload.name}}, //host/a.csv, //host/a.csv",
    "/backup{{payload.name}}, /in/a.csv, /backup/in/a.csv",
    "/backup/{{payload.name}}, /in/a.csv, /backup//in/a.csv",
    "in/{{payload.name}}, C:x, in/C:x",
    "in/{{payload.name}}, sub/a.csv, in/sub/a.csv",
    "in/{{payload.name}}, a..b, in/a..b",
    "in/{{payload.name}}, ..., in/...",
    "../{{payload.name}}, x, ../x",
    "in/{{payload.name}}/../b, a, in/a/../b",
    "in/{{{payload.name}}}, x, in/x",
    "in/\\{{{payload.name}}, x, in/{{{payload.name}}",
    "'  {{payload.name}}  ', ' /in/a.csv ', /in/a.csv"
  })
  void aSettingIsFilledInAsBefore(String setting, String name, String path) throws Exception {
    try (NodeHarness h = sftp("write", setting, null, true)) {
      h.send(named(name));
      assertThat(h.next("out").payload().path("path").asString()).isEqualTo(path);
    }
  }

  @Test
  void aVariableIsTheOperatorsAndMayHoldDots() throws Exception {
    try (NodeHarness h =
        NodeHarness.of(Sftp.class)
            .service("box", server.withPassword())
            .pluginData(TestServer.tempFolder("data"))
            .config(Map.of("service", "box", "operation", "write", "path", "{{vars.base}}/{{payload.name}}"))
            .variable("base", "../in")
            .simulating(true)
            .start()) {
      h.send(named("x"));
      assertThat(h.next("out").payload().path("path").asString()).isEqualTo("../in/x");
      h.send(named("../x"));
      assertThat(h.nextError().error().what()).contains("{{payload.name}}");
    }
  }

  @Test
  void aSecretIsTheOperatorsAndMayHoldDots() throws Exception {
    try (NodeHarness h =
        NodeHarness.of(Sftp.class)
            .service("box", server.withPassword())
            .pluginData(TestServer.tempFolder("data"))
            .config(Map.of("service", "box", "operation", "write", "path", "{{secrets.base}}/{{payload.name}}"))
            .secret("base", "../in")
            .simulating(true)
            .start()) {
      h.send(named("x"));
      assertThat(h.next("out").payload().path("path").asString()).isEqualTo("../in/x");
      h.send(named("../x"));
      assertThat(h.nextError().error().what()).contains("{{payload.name}}");
    }
  }

  @ParameterizedTest(name = "{0} with {1}")
  @CsvSource({
    "{{payload.name}}, ../x", "' {{payload.name}}', ' ../x'", "'  in/{{payload.name}}', ..", "in/.{{payload.name}}, .", "in/.{{payload.name}}, ./x",
    "in/.{{payload.name}}., ''", "in/{{{payload.name}}}, ../x", "in/{{payload.name}}{{payload.name}}, .",
    "in/{{json payload.name}}, a/../b"
  })
  void dotsPutTogetherFromPiecesAreFoundToo(String setting, String name) throws Exception {
    try (NodeHarness h = sftp("write", setting, null, true)) {
      h.send(named(name));
      assertThat(h.nextError().error().what()).contains("brings a \"..\" into the path");
    }
  }

  /** Such a setting lets the message name any place, so the draft check has to say so. */
  @Test
  void aSettingThatBeginsWithTheValueIsWarnedBehindAnOutsideTrigger() {
    var c =
        Configs.build(
            Sftp.Config.class,
            Map.of("service", "s", "operation", "rename", "path", "{{payload.path}}", "to", "{{payload.path}}.done"));
    assertThat(new Sftp().validate(c, SimulateAndDraftTest.draftWithUpstream(List.of("HTTP In"))))
        .allSatisfy(x -> assertThat(x.message()).contains("HTTP In").contains("Anyone who can send"))
        .extracting(Problem::field)
        .containsExactlyInAnyOrder("path", "to");
    assertThat(new Sftp().validate(c, SimulateAndDraftTest.draftWithUpstream(List.of()))).isEmpty();
  }
}
