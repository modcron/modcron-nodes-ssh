// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.node.Message;
import com.modcron.testing.NodeHarness;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The host key: remembered at first connect, a changed key refused (naming both fingerprints, with
 * an alarm), an Expected host key matched or missed, forget-host-key, and Don't check.
 */
class HostKeyTest {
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

  NodeHarness command(SshService service) {
    return NodeHarness.of(SshCommand.class)
        .service("box", service)
        .pluginData(data)
        .config(Map.of("service", "box", "command", "echo hi"))
        .start();
  }

  SshService expecting(String expected, boolean dontCheck) {
    return new SshService(
        "127.0.0.1", server.port(), TestServer.USER, null, null, TestServer.PASSWORD, false, expected, dontCheck);
  }

  /** The remembered keys file, wherever the plugin data folder of the namespace is. */
  String remembered() throws Exception {
    try (var all = Files.walk(data)) {
      Path f = all.filter(p -> p.getFileName().toString().equals(HostKeys.FILE)).findFirst().orElse(null);
      return f == null ? "" : Files.readString(f);
    }
  }

  @Test
  void theFirstConnectRemembersTheKeyAndLogsItsFingerprint() throws Exception {
    try (NodeHarness h = command(server.withPassword())) {
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("hi\n");
      assertThat(String.join("\n", h.log()))
          .contains("Remembered the host key of 127.0.0.1:" + server.port())
          .contains(server.fingerprint());
      assertThat(remembered())
          .contains("127.0.0.1:" + server.port() + " " + HostKeys.line(server.hostKey()));
    }
    // a later node of the namespace finds it remembered and checks it: no new line
    try (NodeHarness h = command(server.withPassword())) {
      h.send("{}");
      assertThat(h.next("out")).isNotNull();
      assertThat(String.join("\n", h.log())).doesNotContain("Remembered the host key");
    }
  }

  @Test
  void aChangedKeyIsRefusedNamingBothFingerprintsAndTheNodeAlarms() throws Exception {
    String first = server.fingerprint();
    try (NodeHarness h = command(server.withPassword())) {
      h.send("{}");
      h.next("out");
      server.changeHostKey();
      String now = server.fingerprint();
      int signIns = server.signIns.get();
      server.dropAll();
      var alarm = h.awaitAlarm();
      assertThat(alarm.text()).contains(now).contains(first);
      h.send("{}");
      Message err = h.nextError();
      assertThat(err.error().what())
          .contains("its host key is " + now)
          .contains("remembered at first connect is " + first)
          .contains("Nothing was sent")
          .contains("in Operate, right-click this node › Forget host key");
      // refused before signing in: the password never went to the server with the new key
      assertThat(server.signIns.get()).isEqualTo(signIns);
      assertThat(server.commands).containsExactly("echo hi");
    }
  }

  @Test
  void forgetHostKeyRemembersTheNewKeyAtTheNextConnect() throws Exception {
    try (NodeHarness h = command(server.withPassword())) {
      h.send("{}");
      h.next("out");
      server.changeHostKey();
      server.dropAll();
      h.awaitAlarm();
      h.perform("forget-host-key");
      assertThat(String.join("\n", h.log())).contains("Forgot the remembered host key of 127.0.0.1:");
      long end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
      while (h.alarm() != null && System.nanoTime() < end) Thread.sleep(20);
      assertThat(h.alarm()).isNull();
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("hi\n");
      assertThat(remembered()).contains(HostKeys.line(server.hostKey()));
    }
  }

  @Test
  void anExpectedFingerprintThatMatchesConnects() throws Exception {
    try (NodeHarness h = command(expecting(server.fingerprint(), false))) {
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("hi\n");
      assertThat(remembered()).isEmpty(); // pinned: nothing to remember
    }
  }

  @Test
  void anExpectedKnownHostsLineThatMatchesConnects() throws Exception {
    String line = "[127.0.0.1]:" + server.port() + " " + HostKeys.line(server.hostKey());
    try (NodeHarness h = command(expecting(line, false))) {
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("hi\n");
    }
  }

  @Test
  void anExpectedKeyThatMissesIsRefusedBeforeSigningIn() throws Exception {
    String other = HostKeys.fingerprint(TestServer.newHostKey().getPublic());
    try (NodeHarness h = command(expecting(other, false))) {
      var alarm = h.awaitAlarm();
      assertThat(alarm.text()).contains(server.fingerprint()).contains(other);
      h.send("{}");
      assertThat(h.nextError().error().what())
          .contains("its host key is " + server.fingerprint())
          .contains("Expected host key is " + other);
      assertThat(server.signIns.get()).isZero();
      assertThat(server.commands).isEmpty();
    }
  }

  @Test
  void anExpectedHostKeyThatIsNeitherIsSaidInWords() throws Exception {
    try (NodeHarness h = command(expecting("not a key", false))) {
      assertThat(h.awaitAlarm().text())
          .contains("neither a SHA256: fingerprint nor a known_hosts line");
    }
  }

  @Test
  void dontCheckAcceptsAnyKeyAndSaysSoInTheLog() throws Exception {
    try (NodeHarness h = command(expecting(null, true))) {
      Logs.await(h, "Don't check the host key is on");
      h.send("{}");
      h.next("out");
      server.changeHostKey();
      server.dropAll();
      Thread.sleep(300);
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("hi\n");
      assertThat(remembered()).isEmpty();
    }
  }

  @Test
  void withoutPluginDataAndWithoutAnExpectedKeyNothingIsSent() throws Exception {
    try (NodeHarness h =
        NodeHarness.of(SshCommand.class)
            .service("box", server.withPassword())
            .config(Map.of("service", "box", "command", "echo hi"))
            .start()) {
      assertThat(h.awaitAlarm().text()).contains("keeps no plugin data");
      assertThat(server.signIns.get()).isZero();
    }
  }
}
