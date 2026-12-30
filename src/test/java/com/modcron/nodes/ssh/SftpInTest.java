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
            .hasMessageContaining("file too large: 1 MB at most");
      }
      h.expectNothing(Duration.ofMillis(300));
      // also in the node log: OpenSSH's sftp shows the client only "Failure"
      assertThat(Logs.await(h, "Refused the upload of '/big.bin' from 127.0.0.1 (scanner)"))
          .contains("file too large: 1 MB at most");
    }
  }

  @Test
  void limitTestAnUploadWithNoRoomInWorkingMemoryIsRefusedInWordsToTheClientAndInTheLog()
      throws Exception {
    java.time.Duration waited = SftpIn.waitForMemory;
    SftpIn.waitForMemory = Duration.ofMillis(200);
    var logs = new com.modcron.engine.spi.InMemoryLogRepository(100, 100, 1000, 100);
    var engine =
        com.modcron.engine.Engine.builder()
            .classPathNodeTypes(false)
            .nodeTypes(SftpIn.class, TestFlow.Sink.class)
            .ownSecrets(new com.modcron.engine.spi.OwnSecretsStore.InMemory())
            .socketsAnyPort(true, "127.0.0.1", Map.of())
            .logRepository(logs)
            // 64 KiB of working memory, and nothing larger given alone: a 1 MiB file has no room
            .workBytes(64 * 1024, Long.MAX_VALUE / 4)
            .build();
    engine.start();
    try {
      String ns = engine.configure().draft().configuration().namespaces().getFirst().id();
      engine
          .configure()
          .putFlow(
              new com.modcron.engine.configuration.Flow(
                  "f",
                  ns,
                  "f",
                  "",
                  java.util.List.of(
                      TestFlow.node(
                          "up",
                          "sftp-in",
                          Map.of(
                              "socket", port + "/tcp",
                              "allowedKeys", TestKeys.publicLine("ed25519"),
                              "largestFileMib", 4)),
                      TestFlow.node("sink", "ssh-test-sink", Map.of("key", "no-room"))),
                  java.util.List.of(TestFlow.wire("up", "out", "sink")),
                  java.util.List.of()));
      engine.configure().deploy("test");
      SmallHeapServerMain.awaitListening(port);
      try (ClientSession s = client.signIn(port, "scanner", TestKeys.pair("ed25519"), null);
          SftpClient f = sftp(s)) {
        assertThatThrownBy(
                () -> {
                  try (OutputStream out = f.write("/scan.pdf")) {
                    out.write(new byte[1 << 20]);
                  }
                })
            .hasMessageContaining(
                "too large for this server now: its working memory (64 KB) holds a file of up to"
                    + " about 64 KB when it is the only upload, about 32 KB while others are held;"
                    + " try again when it is quieter, or send a smaller file");
      }
      String line = null;
      long end = System.nanoTime() + 10_000_000_000L;
      while (line == null && System.nanoTime() < end) {
        line =
            logs.lines(com.modcron.engine.LogQuery.all(1000)).stream()
                .map(com.modcron.engine.LogLine::text)
                .filter(t -> t.startsWith("Refused the upload of '/scan.pdf' from 127.0.0.1 (scanner)"))
                .findFirst()
                .orElse(null);
        Thread.sleep(20);
      }
      assertThat(line).contains("too large for this server now");
      assertThat(TestFlow.Sink.of("no-room").poll(300, java.util.concurrent.TimeUnit.MILLISECONDS)).isNull();
    } finally {
      SftpIn.waitForMemory = waited;
      engine.shutdown(Duration.ofSeconds(5));
    }
  }

  @Test
  void refusedUploadsAreSaidAtMostOnceEveryTenSeconds() {
    var r = new SftpIn.RefusedUploads();
    assertThat(r.line("10.0.0.1", "cam", "'/a'", "busy, try again"))
        .isEqualTo("Refused the upload of '/a' from 10.0.0.1 (cam): busy, try again.");
    assertThat(r.line("10.0.0.2", "cam", "'/b'", "busy, try again")).isNull();
    assertThat(r.line("10.0.0.2", "cam", "'/c'", "busy, try again")).isNull();
    // the window's count is said when it ends, or at the node's stop
    assertThat(r.counted()).isEqualTo("Refused 2 more uploads in the 10 s after the last line.");
    assertThat(r.counted()).isNull();
    assertThat(r.line("10.0.0.2", "cam", "'/d'", "busy, try again")).isNull();
    java.util.List<String> said = new java.util.ArrayList<>();
    r.close(said::add);
    assertThat(said).containsExactly("Refused 1 more upload in the 10 s after the last line.");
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

  NodeHarness withPassword() {
    return NodeHarness.of(SftpIn.class).socketsAnyPort()
        .secret("cam-pw", "cam-secret-1")
        .config(Map.of("socket", port + "/tcp", "alsoPassword", true, "user", "camera", "password", "cam-pw"))
        .start();
  }

  @Test
  void aPasswordSignsInOnlyWhenAllowedAndWrongOnesBackOffPerAddress() throws Exception {
    // longer than a sign-in can take on a busy machine, so the address is still waiting at the next try
    SshListener.backoffFirst = SshListener.BACKOFF_MAX;
    try (NodeHarness h = withPassword()) {
      try (ClientSession s = client.signIn(port, "camera", null, "cam-secret-1")) {
        assertThat(s.isAuthenticated()).isTrue();
      }
      assertThatThrownBy(() -> client.signIn(port, "camera", null, "wrong")).isInstanceOf(Exception.class);
      String log = Logs.await(h, "Refused a sign-in from 127.0.0.1 with a password for user camera");
      assertThat(log).contains("it waits");
      // the address waits: even the right password is refused meanwhile
      assertThatThrownBy(() -> client.signIn(port, "camera", null, "cam-secret-1")).isInstanceOf(Exception.class);
      assertThat(String.join("\n", h.log())).doesNotContain("cam-secret-1").doesNotContain("wrong");
    }
    // a short wait, to see it end: sleeping longer than the wait is only slower, never wrong
    SshListener.backoffFirst = Duration.ofMillis(200);
    try (NodeHarness h = withPassword()) {
      // first, while the address has nothing to wait for: only the user name can refuse this one
      assertThatThrownBy(() -> client.signIn(port, "intruder", null, "cam-secret-1")).isInstanceOf(Exception.class);
      assertThatThrownBy(() -> client.signIn(port, "camera", null, "wrong")).isInstanceOf(Exception.class);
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
