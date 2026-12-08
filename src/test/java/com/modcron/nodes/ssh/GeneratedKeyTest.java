// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.modcron.engine.NodeTester;
import com.modcron.engine.SimulationResult;
import com.modcron.testing.NodeHarness;
import com.modcron.testing.TestServices;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A key Modcron generates for a service: no key is an alarm until generate-key; the key signs in
 * once its public key is authorized; replace-key makes the old one no longer used; the file is
 * owner-only; no key material reaches a log line or the configuration (what an export is made of).
 */
class GeneratedKeyTest {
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

  SshService generated() {
    return new SshService("127.0.0.1", server.port(), TestServer.USER, null, null, null, true, null, false);
  }

  NodeHarness command() {
    return NodeHarness.of(SshCommand.class)
        .service("box", generated())
        .pluginData(data)
        .config(Map.of("service", "box", "command", "whoami"))
        .start();
  }

  /** The public key line the node log shows after the text, waiting for it. */
  static String publicLineAfter(NodeHarness h, String text) throws Exception {
    String all = Logs.await(h, text);
    var m = java.util.regex.Pattern.compile(java.util.regex.Pattern.quote(text) + ".*?(ssh-ed25519 \\S+ modcron-box)").matcher(all);
    String last = null;
    while (m.find()) last = m.group(1);
    assertThat(last).as(all).isNotNull();
    return last;
  }

  static void awaitAlarm(NodeHarness h, String part) throws InterruptedException {
    long end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
    while (System.nanoTime() < end) {
      var a = h.alarm();
      if (a != null && a.text().contains(part)) return;
      Thread.sleep(20);
    }
    var a = h.alarm();
    assertThat(a == null ? null : a.text()).contains(part);
  }

  static void awaitNoAlarm(NodeHarness h) throws InterruptedException {
    long end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
    while (h.alarm() != null && System.nanoTime() < end) Thread.sleep(20);
    assertThat(h.alarm()).isNull();
  }

  Path keyFile() throws Exception {
    try (Stream<Path> all = Files.walk(data)) {
      return all.filter(p -> p.toString().contains(GeneratedKeys.FOLDER) && p.toString().endsWith(".key"))
          .findFirst()
          .orElse(null);
    }
  }

  @Test
  void noKeyIsAnAlarmUntilGeneratedThenTheKeySignsInOnceAuthorized() throws Exception {
    try (NodeHarness h = command()) {
      assertThat(h.awaitAlarm().text()).startsWith("No key yet: generate one.");
      h.perform("generate-key");
      String line = publicLineAfter(h, "Generated a key for service 'box'");
      assertThat(line).startsWith("ssh-ed25519 AAAA").endsWith(" modcron-box");
      // the server does not know it yet: refused in words
      awaitAlarm(h, "refused the sign-in as alice (tried the generated key)");
      server.authorize(line);
      awaitNoAlarm(h);
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("alice\n");
      // a second generate is refused in words: the key stays
      assertThatThrownBy(() -> h.perform("generate-key")).hasMessageContaining("has a generated key already");
      awaitAlarm(h, "has a generated key already");
      h.perform("show-public-key");
      assertThat(publicLineAfter(h, "The public key of service 'box'")).isEqualTo(line);
      // one log line holds the whole public key line, to copy
      assertThat(h.log()).anyMatch(l -> l.endsWith(": " + line));
    }
  }

  @Test
  void replaceKeyMakesANewKeyAndTheOldOneNoLongerSignsIn() throws Exception {
    try (NodeHarness h = command()) {
      h.perform("generate-key");
      String old = publicLineAfter(h, "Generated a key for service 'box'");
      server.authorize(old);
      awaitNoAlarm(h);
      h.perform("replace-key");
      String fresh = publicLineAfter(h, "Replaced the key for service 'box'");
      assertThat(fresh).isNotEqualTo(old);
      // the server still knows only the old key: the next SSH connection signs in with the new one
      server.dropAll();
      awaitAlarm(h, "refused the sign-in as alice (tried the generated key)");
      h.send("{}");
      assertThat(h.nextError().error().what()).contains("refused the sign-in");
      server.authorize(fresh);
      awaitNoAlarm(h);
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("alice\n");
    }
  }

  @Test
  void theKeyFileIsOwnerOnlyAndNoKeyMaterialReachesALogLineOrTheConfiguration() throws Exception {
    try (NodeHarness h = command()) {
      h.perform("generate-key");
      String line = publicLineAfter(h, "Generated a key for service 'box'");
      Path file = keyFile();
      assertThat(file).isNotNull();
      String text = Files.readString(file);
      assertThat(text).startsWith("-----BEGIN OPENSSH PRIVATE KEY-----");
      if (Files.getFileStore(file).supportsFileAttributeView("posix")) {
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(file))).isEqualTo("rw-------");
      }
      try (Stream<Path> left = Files.list(file.getParent())) {
        assertThat(left.toList()).containsExactly(file); // nothing half-written beside it
      }
      server.authorize(line);
      awaitNoAlarm(h);
      h.send("{}");
      h.next("out");
      h.perform("show-public-key");
      Logs.await(h, "The public key of service 'box'");
      List<String> body =
          text.lines().filter(l -> !l.startsWith("-----") && l.length() > 16).toList();
      String logs = String.join("\n", h.log());
      String config =
          TestFlow.JSON.writeValueAsString(h.engine().configure().draft().configuration());
      for (String b : body) {
        assertThat(logs).doesNotContain(b);
        assertThat(config).doesNotContain(b);
      }
      // the configuration (what an export is made of) holds only the switch, not even the public key
      assertThat(config).contains("\"generatedKey\":true").doesNotContain(line.split(" ")[1]);
    }
  }

  @Test
  void aServerWithoutPluginDataSaysSoAndKeepsNoKey() throws Exception {
    try (NodeHarness h =
        NodeHarness.of(SshCommand.class)
            .service("box", generated())
            .config(Map.of("service", "box", "command", "whoami"))
            .start()) {
      assertThat(h.awaitAlarm().text()).contains("cannot keep a key Modcron generates");
      assertThatThrownBy(() -> h.perform("generate-key")).hasMessageContaining("keeps no plugin data");
    }
  }

  @Test
  void simulateMakesNoKey() {
    SimulationResult r =
        NodeTester.of(SshCommand.class)
            .setUp(new TestServices().service("box", generated()))
            .run("{\"service\": \"box\", \"command\": \"whoami\"}", "{}");
    assertThat(r.error()).isNull();
    assertThat(r.outputs().getFirst().message().payload().path("simulated").asBoolean()).isTrue();
    assertThat(server.sessions()).isZero();
  }
}
