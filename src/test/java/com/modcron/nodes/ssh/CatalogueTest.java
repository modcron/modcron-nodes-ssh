// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.engine.Engine;
import com.modcron.engine.NodeTypeInfo;
import java.io.InputStream;
import java.util.List;
import java.util.Properties;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/** What the configuration window and bots see of the plugin's node types and its service type. */
class CatalogueTest {
  static final List<Class<?>> TYPES = List.of(SshCommand.class, Sftp.class);

  /** The server side: the listening triggers. */
  static final List<Class<?>> SERVER_TYPES = List.of(SftpIn.class, SshIn.class);

  @Test
  void everyNodeTypeIsDescribedAndEveryFieldHasHelp() {
    List<NodeTypeInfo> types = load(TYPES);
    assertThat(types).hasSize(2);
    for (NodeTypeInfo t : types) {
      assertThat(t.description()).as(t.id()).isNotBlank();
      assertThat(t.icon()).as(t.id()).isNotBlank();
      assertThat(t.category()).as(t.id()).isEqualTo("ssh");
      assertThat(t.kind()).isEqualTo("processing");
      // simulating sends nothing to the server: it says what would run or move
      assertThat(t.simulateSafe()).as(t.id()).isTrue();
      // where to find the actions, in the node's own help
      assertThat(t.description())
          .contains("in Operate, right-click the node")
          .contains("Generate key")
          .contains("Replace key")
          .contains("Show public key")
          .contains("Forget host key");
      assertThat(t.controlActions())
          .extracting("name")
          .containsExactlyInAnyOrder("forget-host-key", "generate-key", "replace-key", "show-public-key");
      // the menu's words, the same the help names
      assertThat(t.controlActions())
          .extracting("name", "label")
          .containsExactlyInAnyOrder(
              org.assertj.core.groups.Tuple.tuple("forget-host-key", "Forget host key"),
              org.assertj.core.groups.Tuple.tuple("generate-key", "Generate key"),
              org.assertj.core.groups.Tuple.tuple("replace-key", "Replace key"),
              org.assertj.core.groups.Tuple.tuple("show-public-key", "Show public key"));
      var service = t.fields().stream().filter(f -> f.name().equals("service")).findFirst().get();
      assertThat(service.kind()).isEqualTo("service");
      assertThat(service.required()).isTrue();
      for (var f : t.fields()) {
        assertThat(f.help()).as(t.id() + "." + f.name()).isNotBlank();
        assertThat(f.label()).as(t.id() + "." + f.name()).isNotBlank();
        if (f.templates()) {
          assertThat(f.help()).as(t.id() + "." + f.name() + " says {{path}}").contains("{{path}}");
        }
        if (f.showWhen() != null && !f.showWhen().isEmpty()) {
          var m = Pattern.compile("([A-Za-z]+)(!?=)(.+)").matcher(f.showWhen());
          assertThat(m.matches()).as(t.id() + "." + f.name() + " " + f.showWhen()).isTrue();
          var other = t.fields().stream().filter(x -> x.name().equals(m.group(1))).findFirst();
          assertThat(other).as(t.id() + "." + f.name() + " names a field").isPresent();
          for (String v : m.group(3).split("\\|")) {
            if (other.get().kind().equals("boolean")) {
              assertThat(v).as(t.id() + "." + f.name()).isIn("true", "false");
            } else {
              assertThat(other.get().options()).as(t.id() + "." + f.name() + " " + v).contains(v);
            }
          }
        }
      }
    }
  }

  @Test
  void theServiceTypeKeepsTheKeyPassphraseAndPasswordSecret() {
    Engine engine = Engine.builder().classPathNodeTypes(false).nodeTypes(SshService.class).build();
    engine.start();
    try {
      var ssh =
          engine.monitor().serviceTypes().stream()
              .filter(s -> s.id().equals("ssh"))
              .findFirst()
              .orElseThrow();
      assertThat(ssh.name()).isEqualTo("SSH server");
      assertThat(ssh.fields())
          .extracting("name")
          .containsExactly(
              "host",
              "port",
              "user",
              "privateKey",
              "passphrase",
              "password",
              "generatedKey",
              "expectedHostKey",
              "dontCheckHostKey");
      for (var f : ssh.fields()) {
        assertThat(f.help()).as(f.name()).isNotBlank();
        assertThat(f.kind())
            .as(f.name())
            .isEqualTo(
                switch (f.name()) {
                  case "privateKey", "passphrase", "password" -> "secret";
                  case "dontCheckHostKey", "generatedKey" -> "boolean";
                  case "port" -> "number";
                  default -> "text";
                });
      }
      var dontCheck = ssh.fields().getLast();
      assertThat(dontCheck.defaultValue().asBoolean()).isFalse();
      // the risk, in one sentence
      assertThat(dontCheck.help()).contains("pose as the server");
      var generated = ssh.fields().stream().filter(f -> f.name().equals("generatedKey")).findFirst().get();
      assertThat(generated.help()).contains("in Operate, right-click one of its SSH nodes › Generate key");
      assertThat(generated.help())
          .contains(
              "Removing the service in a deploy loses its generated key for good; rolling back"
                  + " brings the service back without it: generate again and update"
                  + " authorized_keys.")
          .contains("For a service of the whole server, Generate key and Replace key work only when"
              + " called with a key, or by a user, that has a level for the whole server.")
          .contains("encrypted secrets file");
    } finally {
      engine.shutdown(java.time.Duration.ZERO);
    }
  }

  @Test
  void theServiceRecordAndTheSettingsNeverPrintASecret() {
    SshService s = new SshService("h", 22, "u", "KEY-TEXT-1", "PASS-PHRASE-2", "PW-3", false, null, false);
    assertThat(s.toString()).doesNotContain("KEY-TEXT-1").doesNotContain("PASS-PHRASE-2").doesNotContain("PW-3");
    var settings = SshConnections.Settings.of(s);
    assertThat(settings.toString()).isEqualTo("Settings[u@h:22]");
    assertThat(settings.need().key()).doesNotContain("PW-3").doesNotContain("KEY-TEXT-1");
  }

  @Test
  void theTriggersAreInTheSshGroupToo() throws Exception {
    assertThat(SshIn.class.getAnnotation(com.modcron.node.NodeType.class).category()).isEqualTo("ssh");
    assertThat(SftpIn.class.getAnnotation(com.modcron.node.NodeType.class).category()).isEqualTo("ssh");
  }

  @Test
  void theJarRecordsTheNodeApiItIsBuiltAgainst() throws Exception {
    // written by the Node API's annotation processor (rc1's Node API is 0.4.0)
    // the plugin's own classes (the tests' classes have an index of their own test nodes)
    java.nio.file.Path classes =
        java.nio.file.Path.of(SshCommand.class.getProtectionDomain().getCodeSource().getLocation().toURI());
    String recorded =
        java.nio.file.Files.readString(classes.resolve("META-INF/modcron/node-api-version")).strip();
    Properties api = new Properties();
    try (InputStream in = com.modcron.node.NodeType.class.getResourceAsStream("/META-INF/modcron/node-api.properties")) {
      api.load(in);
    }
    // the rule a server loads by: the same major version, a minor version no newer than its own
    // (built against rc1's 0.4.0, the plugin's tests also run on a newer Node API)
    String[] built = recorded.split("\\.");
    String[] here = api.getProperty("version").split("\\.");
    assertThat(built[0]).as("major").isEqualTo(here[0]);
    assertThat(Integer.parseInt(built[1])).as("minor").isLessThanOrEqualTo(Integer.parseInt(here[1]));
    String index = java.nio.file.Files.readString(classes.resolve("META-INF/modcron/node-types"));
    assertThat(index)
        .contains("com.modcron.nodes.ssh.SshCommand")
        .contains("com.modcron.nodes.ssh.Sftp")
        .contains("com.modcron.nodes.ssh.SftpIn")
        .contains("com.modcron.nodes.ssh.SshIn")
        .contains("com.modcron.nodes.ssh.SshService");
  }

  @Test
  void theServerSideIsDescribedAndTakesOutsideInput() {
    List<NodeTypeInfo> types = load(SERVER_TYPES);
    assertThat(types).hasSize(2);
    for (NodeTypeInfo t : types) {
      assertThat(t.description()).as(t.id()).isNotBlank();
      assertThat(t.icon()).as(t.id()).isNotBlank();
      for (var f : t.fields()) {
        assertThat(f.help()).as(t.id() + "." + f.name()).isNotBlank();
        assertThat(f.label()).as(t.id() + "." + f.name()).isNotBlank();
      }
      assertThat(t.kind()).isEqualTo("trigger");
      {
        assertThat(t.category()).isEqualTo("ssh");
        if (t.id().equals("ssh-in")) {
          assertThat(t.controlActions()).extracting("name").containsExactlyInAnyOrder("rotate-host-key", "close-sessions");
          assertThat(t.controlActions()).extracting("label").containsExactlyInAnyOrder("Rotate host key", "Close sessions");
        } else {
          assertThat(t.controlActions()).extracting("name").containsExactly("rotate-host-key");
          assertThat(t.controlActions()).extracting("label").containsExactly("Rotate host key");
        }
        assertThat(t.description()).contains("Rotate host key").contains("A trigger has no error output");
        var password = t.fields().stream().filter(f -> f.name().equals("password")).findFirst().get();
        assertThat(password.kind()).isEqualTo("secret");
        assertThat(password.showWhen()).isEqualTo("alsoPassword=true");
        assertThat(t.fields().stream().filter(f -> f.name().equals("alsoPassword")).findFirst().get().help())
            .contains("cameras, scanners and printers");
      }
    }
    // a trigger takes outside input: the annotation, read where the draft check reads it
    assertThat(SftpIn.class.getAnnotation(com.modcron.node.NodeType.class).takesOutsideInput()).isTrue();
    assertThat(SshIn.class.getAnnotation(com.modcron.node.NodeType.class).takesOutsideInput()).isTrue();
  }

  static List<NodeTypeInfo> load(List<Class<?>> list) {
    Engine engine =
        Engine.builder()
            .classPathNodeTypes(false)
            .nodeTypes(list.toArray(Class<?>[]::new))
            .nodeTypes(SshService.class)
            .build();
    engine.start();
    try {
      return engine.monitor().nodeTypes();
    } finally {
      engine.shutdown(java.time.Duration.ZERO);
    }
  }
}
