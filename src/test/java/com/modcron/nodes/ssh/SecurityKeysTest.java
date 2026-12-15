// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.modcron.node.Configs;
import com.modcron.node.Problem;
import com.modcron.testing.NodeHarness;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.sftp.client.SftpClient;
import org.apache.sshd.sftp.client.SftpClientFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Security keys (FIDO: sk-ssh-ed25519, sk-ecdsa) on SSH In and SFTP In: allowed in Allowed public
 * keys, signed in with when touched, refused in words when not (unless the line says
 * no-touch-required) or not verified where it says verify-required. The keys are stand-ins made by
 * the test ({@link TestSecurityKey}); a key type the nodes do not take is named in the draft check.
 */
class SecurityKeysTest {
  TestClient client;
  int port;

  @BeforeEach
  void up() {
    client = new TestClient();
    port = TestClient.freePort();
  }

  @AfterEach
  void down() {
    client.close();
  }

  NodeHarness sshIn(String allowedKeys) {
    return NodeHarness.of(SshIn.class)
        .socketsAnyPort()
        .config(Map.of("socket", port + "/tcp", "allowedKeys", allowedKeys))
        .start();
  }

  ClientSession signIn(TestSecurityKey key, byte flags) throws Exception {
    key.signWith(client, flags);
    return client.signIn(port, "tim", key.pair(), null);
  }

  @Test
  void aTouchedEd25519SecurityKeySignsInToSshIn() throws Exception {
    TestSecurityKey key = TestSecurityKey.ed25519();
    try (NodeHarness h = sshIn(TestKeys.publicLine("ed25519") + "\n" + key.line() + "\n");
        ClientSession s = signIn(key, TestSecurityKey.TOUCHED)) {
      assertThat(s.isAuthenticated()).isTrue();
    }
  }

  @Test
  void aTouchedEcdsaSecurityKeySignsInToSshIn() throws Exception {
    TestSecurityKey key = TestSecurityKey.ecdsa();
    try (NodeHarness h = sshIn(key.line());
        ClientSession s = signIn(key, TestSecurityKey.TOUCHED)) {
      assertThat(s.isAuthenticated()).isTrue();
    }
  }

  @Test
  void aSecurityKeyNotTouchedIsRefusedInWords() throws Exception {
    TestSecurityKey key = TestSecurityKey.ed25519();
    try (NodeHarness h = sshIn(key.line())) {
      assertThatThrownBy(() -> signIn(key, (byte) 0)).hasMessageContaining("No more authentication methods");
      assertThat(Logs.await(h, "Refused a sign-in from 127.0.0.1 with key " + HostKeys.fingerprint(key.key)))
          .contains(
              "(the security key was not touched; its line does not say no-touch-required, so each"
                  + " sign-in needs a touch: touch it when it asks)");
    }
  }

  @Test
  void noTouchRequiredInItsLineLetsAnUntouchedSecurityKeyIn() throws Exception {
    TestSecurityKey key = TestSecurityKey.ecdsa();
    try (NodeHarness h = sshIn("no-touch-required " + key.line());
        ClientSession s = signIn(key, (byte) 0)) {
      assertThat(s.isAuthenticated()).isTrue();
    }
  }

  @Test
  void verifyRequiredInItsLineRefusesAKeyNotVerifiedInWords() throws Exception {
    TestSecurityKey key = TestSecurityKey.ed25519();
    try (NodeHarness h = sshIn("verify-required " + key.line())) {
      assertThatThrownBy(() -> signIn(key, TestSecurityKey.TOUCHED))
          .hasMessageContaining("No more authentication methods");
      assertThat(Logs.await(h, "Refused a sign-in from 127.0.0.1 with key " + HostKeys.fingerprint(key.key)))
          .contains(
              "(the sign-in was not verified by PIN or fingerprint, which verify-required in its line"
                  + " asks for: verify when the key asks)");
    }
    port = TestClient.freePort();
    try (NodeHarness h = sshIn("verify-required " + key.line());
        ClientSession s = signIn(key, (byte) (TestSecurityKey.TOUCHED | TestSecurityKey.VERIFIED))) {
      assertThat(s.isAuthenticated()).isTrue();
    }
  }

  @Test
  void aSecurityKeySignsInToSftpInToo() throws Exception {
    TestSecurityKey key = TestSecurityKey.ed25519();
    try (NodeHarness h =
            NodeHarness.of(SftpIn.class)
                .socketsAnyPort()
                .config(Map.of("socket", port + "/tcp", "allowedKeys", key.line()))
                .start();
        ClientSession s = signIn(key, TestSecurityKey.TOUCHED);
        SftpClient f = SftpClientFactory.instance().createSftpClient(s)) {
      assertThat(s.isAuthenticated()).isTrue();
    }
  }

  @Test
  void securityKeyLinesPassTheDraftCheckAndATypeNotTakenIsNamed() throws Exception {
    String sk = TestSecurityKey.ed25519().line();
    String skEcdsa = TestSecurityKey.ecdsa().line();
    var fine =
        Configs.build(
            SshIn.Config.class,
            Map.of("socket", "2222/tcp", "allowedKeys", sk + "\nno-touch-required " + skEcdsa + "\n"));
    assertThat(new SshIn().validate(fine, SimulateAndDraftTest.draftWithUpstream(List.of())))
        .filteredOn(p -> "allowedKeys".equals(p.field()))
        .isEmpty();

    String text = TestKeys.publicLine("ed25519") + "\n" + line("ssh-dss") + "\n" + line("ssh-foo") + "\n";
    List<Problem> problems = new ArrayList<>();
    AllowedKeys.check("allowedKeys", text, problems);
    assertThat(problems)
        .extracting(Problem::message)
        .anySatisfy(m -> assertThat(m).contains("Line 2 is a ssh-dss key; this node takes ssh-ed25519, ecdsa, rsa and security keys (sk-"))
        .anySatisfy(m -> assertThat(m).contains("Line 3 is a ssh-foo key; this node takes"));
    assertThat(AllowedKeys.parse(text).size()).isEqualTo(1);

    // a type with control characters is named without them
    List<Problem> odd = new ArrayList<>();
    AllowedKeys.check("allowedKeys", line("ssh-\u001b[2Jx"), odd);
    assertThat(odd).extracting(Problem::message).singleElement().satisfies(m -> assertThat(m)
        .contains("Line 1 is a ssh-?[2Jx key;")
        .doesNotContain("\u001b"));
  }

  @Test
  void theHelpNamesTheKeyTypesAndWhatASecurityKeysOptionsDo() {
    assertThat(Listening.KEYS_HELP)
        .contains("ssh-ed25519, ecdsa and rsa keys")
        .contains("security keys (sk-ssh-ed25519, sk-ecdsa)")
        .contains("no-touch-required")
        .contains("verify-required");
  }

  /** A line of this key type with made-up key data (the type is what the check reads). */
  static String line(String type) throws Exception {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    DataOutputStream out = new DataOutputStream(bytes);
    for (String s : List.of(type, "x", "y", "z", "w")) {
      byte[] b = s.getBytes(StandardCharsets.US_ASCII);
      out.writeInt(b.length);
      out.write(b);
    }
    return type + " " + Base64.getEncoder().encodeToString(bytes.toByteArray()) + " old@key";
  }
}
