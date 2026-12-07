// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.modcron.node.Message;
import com.modcron.testing.NodeHarness;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.sftp.client.SftpClient;
import org.apache.sshd.sftp.client.SftpClientFactory;
import org.apache.sshd.sftp.common.SftpException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** SFTP In: an upload starts a flow; what clients may and may not do; who may sign in. */
class SftpInTest {
  TestClient client;
  int port;

  @BeforeEach
  void up() throws Exception {
    SshListener.backoffFirst = java.time.Duration.ofMillis(200);
    client = new TestClient();
    port = TestClient.freePort();
  }

  @AfterEach
  void down() {
    client.close();
  }

  NodeHarness listen(Map<String, Object> more) {
    Map<String, Object> c = new HashMap<>(more);
    c.put("socket", port + "/tcp");
    c.putIfAbsent("allowedKeys", TestKeys.publicLine("ed25519") + " alice@laptop\n# a comment\n");
    return NodeHarness.of(SftpIn.class).socketsAnyPort().config(c).start();
  }

  SftpClient sftp(ClientSession s) throws Exception {
    return SftpClientFactory.instance().createSftpClient(s);
  }

  @Test
  void anUploadedFileStartsAFlowWithTheFileAttached() throws Exception {
    try (NodeHarness h = listen(Map.of())) {
      String log = Logs.await(h, "SSH host key: SHA256:");
      try (ClientSession s = client.signIn(port, "scanner", TestKeys.pair("ed25519"), null);
          SftpClient f = sftp(s)) {
        assertThat(log).contains(HostKeys.fingerprint(client.hostKey.get()));
        f.mkdir("/inbox");
        try (OutputStream out = f.write("/inbox/scan-1.pdf")) {
          out.write("%PDF-1.7 hello".getBytes(StandardCharsets.UTF_8));
        }
        assertThat(f.readDir("/inbox")).noneMatch(e -> e.getFilename().endsWith(".pdf"));
      }
      Message m = h.next("out");
      assertThat(m.payload().path("path").asString()).isEqualTo("/inbox/scan-1.pdf");
      assertThat(m.payload().path("name").asString()).isEqualTo("scan-1.pdf");
      assertThat(m.payload().path("size").asLong()).isEqualTo(14);
      assertThat(m.payload().path("user").asString()).isEqualTo("scanner");
      assertThat(m.payload().path("keyFingerprint").asString())
          .isEqualTo(HostKeys.fingerprint(TestKeys.pair("ed25519").getPublic()));
      assertThat(new String(m.attachments().get("scan-1.pdf").copyBytes(), StandardCharsets.UTF_8))
          .isEqualTo("%PDF-1.7 hello");
    }
  }

  @Test
  void readingDeletingAndAKeyNotAllowedAreRefused() throws Exception {
    try (NodeHarness h = listen(Map.of())) {
      try (ClientSession s = client.signIn(port, "scanner", TestKeys.pair("ed25519"), null);
          SftpClient f = sftp(s)) {
        assertThatThrownBy(() -> f.read("/x.txt").read()).isInstanceOf(SftpException.class);
        assertThatThrownBy(() -> f.open("/x.txt", SftpClient.OpenMode.Read)).isInstanceOf(SftpException.class);
        assertThatThrownBy(() -> f.remove("/x.txt")).isInstanceOf(SftpException.class);
      }
      assertThatThrownBy(() -> client.signIn(port, "scanner", TestKeys.pair("other"), null))
          .hasMessageContaining("No more authentication methods");
      Logs.await(h, "Refused a sign-in from 127.0.0.1 with key "
          + HostKeys.fingerprint(TestKeys.pair("other").getPublic()));
    }
  }

  @Test
  void limitTestAFileOverTheLargestIsRefusedInWordsAndStartsNoFlow() throws Exception {
    try (NodeHarness h = listen(Map.of("largestFileMib", 1))) {
      try (ClientSession s = client.signIn(port, "scanner", TestKeys.pair("ed25519"), null);
          SftpClient f = sftp(s)) {
        assertThatThrownBy(
                () -> {
                  try (OutputStream out = f.write("/big.bin")) {
                    out.write(new byte[(1 << 20) + 1]);
                  }
                })
            .hasMessageContaining("file too large: 1 MiB at most");
      }
      h.expectNothing(Duration.ofMillis(300));
    }
  }

  @Test
  void aHalfWrittenUploadStartsNoFlow() throws Exception {
    try (NodeHarness h = listen(Map.of())) {
      ClientSession s = client.signIn(port, "scanner", TestKeys.pair("ed25519"), null);
      SftpClient f = sftp(s);
      var handle = f.open("/half.bin", SftpClient.OpenMode.Write, SftpClient.OpenMode.Create);
      f.write(handle, 0, new byte[1000]);
      s.close(true); // the client is gone before it closed the file
      h.expectNothing(Duration.ofMillis(500));
    }
  }

  @Test
  void limitTestMostSessionsTurnsTheNextClientAway() throws Exception {
    try (NodeHarness h = listen(Map.of("mostSessions", 1))) {
      try (ClientSession first = client.signIn(port, "a", TestKeys.pair("ed25519"), null)) {
        assertThatThrownBy(() -> client.signIn(port, "b", TestKeys.pair("ed25519"), null))
            .isInstanceOf(Exception.class);
      }
      Thread.sleep(200);
      try (ClientSession again = client.signIn(port, "b", TestKeys.pair("ed25519"), null)) {
        assertThat(again.isAuthenticated()).isTrue();
      }
    }
  }

  @Test
  void aPasswordSignsInOnlyWhenAllowedAndWrongOnesBackOffPerAddress() throws Exception {
    try (NodeHarness h =
        NodeHarness.of(SftpIn.class).socketsAnyPort()
            .secret("cam-pw", "cam-secret-1")
            .config(Map.of("socket", port + "/tcp", "alsoPassword", true, "user", "camera", "password", "cam-pw"))
            .start()) {
      try (ClientSession s = client.signIn(port, "camera", null, "cam-secret-1")) {
        assertThat(s.isAuthenticated()).isTrue();
      }
      assertThatThrownBy(() -> client.signIn(port, "camera", null, "wrong")).isInstanceOf(Exception.class);
      assertThatThrownBy(() -> client.signIn(port, "intruder", null, "cam-secret-1")).isInstanceOf(Exception.class);
      String log = Logs.await(h, "Refused a sign-in from 127.0.0.1 with a password for user camera");
      assertThat(log).doesNotContain("wrong").doesNotContain("cam-secret-1");
      // each wrong password makes the address wait longer: even the right one is refused meanwhile
      assertThat(log).contains("it waits");
      assertThatThrownBy(() -> client.signIn(port, "camera", null, "cam-secret-1")).isInstanceOf(Exception.class);
      Thread.sleep(SshListener.backoffFirst.toMillis() * 4 + 200);
      try (ClientSession s = client.signIn(port, "camera", null, "cam-secret-1")) {
        assertThat(s.isAuthenticated()).isTrue(); // the wait is over, and success starts again
      }
      assertThat(String.join("\n", h.log())).doesNotContain("cam-secret-1").doesNotContain("wrong");
    }
    try (NodeHarness h = listen(Map.of("user", "camera"))) {
      // no password allowed: the user name alone with a password never signs in
      assertThatThrownBy(() -> client.signIn(port, "camera", null, "anything")).isInstanceOf(Exception.class);
    }
  }

  @Test
  void theHostKeyIsKeptAcrossRestartsAndRotateMakesANewOne() throws Exception {
    try (NodeHarness h = listen(Map.of())) {
      try (ClientSession s = client.signIn(port, "a", TestKeys.pair("ed25519"), null)) {}
      var first = client.hostKey.get();
      assertThat(h.ownSecrets()).containsKey(SshListener.HOST_KEY);
      h.restart();
      try (ClientSession s = client.signIn(port, "a", TestKeys.pair("ed25519"), null)) {}
      assertThat(HostKeys.fingerprint(client.hostKey.get())).isEqualTo(HostKeys.fingerprint(first));
      h.perform("rotate-host-key");
      Logs.await(h, "Made a new SSH host key for this node");
      try (ClientSession s = client.signIn(port, "a", TestKeys.pair("ed25519"), null)) {}
      assertThat(HostKeys.fingerprint(client.hostKey.get())).isNotEqualTo(HostKeys.fingerprint(first));
    }
  }

  @Test
  void simulateOpensNoListener() throws Exception {
    try (NodeHarness h =
        NodeHarness.of(SftpIn.class).socketsAnyPort()
            .simulating(true)
            .config(Map.of("socket", port + "/tcp", "allowedKeys", TestKeys.publicLine("ed25519")))
            .start()) {
      assertThatThrownBy(() -> client.signIn(port, "a", TestKeys.pair("ed25519"), null)).isInstanceOf(Exception.class);
      assertThat(h.ownSecrets()).isEmpty();
    }
  }
}
