// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.node.Message;
import com.modcron.testing.NodeHarness;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Signing in with a key, a key with a passphrase, a password; and refusals in words. */
class SignInTest {
  TestServer server;
  Path data;

  @BeforeEach
  void up() throws Exception {
    server = new TestServer(TestServer.tempFolder("files"));
    data = TestServer.tempFolder("data");
  }

  @AfterEach
  void down() throws Exception {
    server.close();
  }

  NodeHarness command(SshService service) {
    return NodeHarness.of(SshCommand.class)
        .service("box", service)
        .pluginData(data)
        .config(Map.of("service", "box", "command", "whoami"))
        .start();
  }

  @Test
  void signsInWithAnEd25519KeyThroughTheJdk() throws Exception {
    try (NodeHarness h = command(server.service(TestServer.key("ed25519"), null, null))) {
      h.send("{}");
      Message out = h.next("out");
      assertThat(out.payload().path("stdout").asString()).isEqualTo("alice\n");
      assertThat(out.payload().path("exitCode").asInt()).isZero();
    }
  }

  @Test
  void signsInWithAKeyAndItsPassphrase() throws Exception {
    try (NodeHarness h =
        command(server.service(TestServer.key("ed25519-passphrase"), "correct horse", null))) {
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("alice\n");
    }
  }

  @Test
  void signsInWithRsaPemAndEcdsaKeys() throws Exception {
    for (String k : new String[] {"rsa-pem", "ecdsa"}) {
      try (NodeHarness h = command(server.service(TestServer.key(k), null, null))) {
        h.send("{}");
        assertThat(h.next("out").payload().path("stdout").asString()).as(k).isEqualTo("alice\n");
      }
    }
  }

  @Test
  void aKeyPastedOnOneLineStillWorks() throws Exception {
    String oneLine = TestServer.key("ed25519").replace('\n', ' ');
    try (NodeHarness h = command(server.service(oneLine, null, null))) {
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("alice\n");
    }
  }

  @Test
  void signsInWithAPassword() throws Exception {
    try (NodeHarness h = command(server.withPassword())) {
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("alice\n");
    }
  }

  @Test
  void aKeyTheServerRefusesFallsBackToThePassword() throws Exception {
    try (NodeHarness h =
        command(server.service(TestServer.key("other"), null, TestServer.PASSWORD))) {
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("alice\n");
    }
  }

  @Test
  void aWrongKeyIsRefusedInWordsWithAnAlarm() throws Exception {
    String key = TestServer.key("other");
    try (NodeHarness h = command(server.service(key, null, null))) {
      var alarm = h.awaitAlarm();
      assertThat(alarm.text()).contains("refused the sign-in as alice").contains("private key");
      h.send("{}");
      Message err = h.nextError();
      assertThat(err.error().what()).contains("refused the sign-in as alice");
      assertNoSecret(h, err, key);
    }
  }

  @Test
  void aWrongPasswordIsRefusedInWordsWithAnAlarm() throws Exception {
    String wrong = "not-the-pw-5521";
    try (NodeHarness h = command(server.service(null, null, wrong))) {
      assertThat(h.awaitAlarm().text()).contains("refused the sign-in as alice (tried the password)");
      h.send("{}");
      Message err = h.nextError();
      assertThat(err.error().what()).contains("refused the sign-in");
      assertNoSecret(h, err, wrong);
    }
  }

  @Test
  void aWrongPassphraseIsSaidWithoutTheKeyOrThePassphrase() throws Exception {
    String key = TestServer.key("ed25519-passphrase");
    try (NodeHarness h = command(server.service(key, "wrong horse", null))) {
      assertThat(h.awaitAlarm().text()).contains("Passphrase is not the right one");
      h.send("{}");
      Message err = h.nextError();
      assertThat(err.error().what()).contains("Passphrase is not the right one");
      assertNoSecret(h, err, key);
      assertNoSecret(h, err, "wrong horse");
    }
  }

  @Test
  void aMissingPassphraseIsSaid() throws Exception {
    try (NodeHarness h = command(server.service(TestServer.key("ed25519-passphrase"), null, null))) {
      assertThat(h.awaitAlarm().text()).contains("protected by a passphrase, and none is given");
    }
  }

  @Test
  void aBrokenKeyIsSaidWithoutTheKey() throws Exception {
    String key = TestServer.key("ed25519");
    String broken = key.substring(0, key.length() / 2) + "\n-----END OPENSSH PRIVATE KEY-----\n";
    try (NodeHarness h = command(server.service(broken, null, null))) {
      assertThat(h.awaitAlarm().text()).contains("private key could not be read");
      h.send("{}");
      assertNoSecret(h, h.nextError(), broken);
    }
  }

  @Test
  void aServiceWithNoKeyAndNoPasswordIsSaid() throws Exception {
    try (NodeHarness h = command(server.service(null, null, null))) {
      assertThat(h.awaitAlarm().text()).contains("gives neither a Private key nor a Password");
    }
  }

  /** No line of the secret (a key's base64 lines, a password) in the error, the log or the alarm. */
  static void assertNoSecret(NodeHarness h, Message err, String secret) {
    for (String part : secret.split("\n")) {
      String p = part.strip();
      if (p.length() < 8 || p.startsWith("-----")) continue;
      assertThat(err.error().what()).doesNotContain(p);
      assertThat(err.payload().toString()).doesNotContain(p);
      assertThat(String.join("\n", h.log())).doesNotContain(p);
      var a = h.alarm();
      if (a != null) assertThat(a.text()).doesNotContain(p);
    }
  }
}
