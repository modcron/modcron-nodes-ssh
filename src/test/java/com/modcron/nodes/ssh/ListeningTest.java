// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.modcron.engine.Engine;
import com.modcron.engine.configuration.Flow;
import com.modcron.engine.configuration.Node;
import com.modcron.node.Configs;
import com.modcron.node.Message;
import com.modcron.testing.NodeHarness;
import java.io.OutputStream;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.sftp.client.SftpClient;
import org.apache.sshd.sftp.client.SftpClientFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The listening nodes' other rules: nothing offered but what the node is for, a busy flow refusing
 * the upload's close, a caller gone before the answer, simulate, the draft check, the declared
 * connections.
 */
class ListeningTest {
  TestClient client;
  int port;
  Engine engine;

  @BeforeEach
  void up() throws Exception {
    client = new TestClient();
    port = TestClient.freePort();
  }

  @AfterEach
  void down() {
    client.close();
    if (engine != null) engine.shutdown(Duration.ofSeconds(5));
  }

  @Test
  void noForwardingOnSftpInAndNoSftpOnSshIn() throws Exception {
    try (NodeHarness h =
        NodeHarness.of(SftpIn.class).socketsAnyPort()
            .config(Map.of("socket", port + "/tcp", "allowedKeys", TestKeys.publicLine("ed25519")))
            .start()) {
      try (ClientSession s = client.signIn(port, "a", TestKeys.pair("ed25519"), null)) {
        // no port forwarding (no command and no shell: OpenSshClientsTest, with the real ssh)
        var tunnel =
            s.createDirectTcpipChannel(
                new org.apache.sshd.common.util.net.SshdSocketAddress("127.0.0.1", 1),
                new org.apache.sshd.common.util.net.SshdSocketAddress("127.0.0.1", port));
        assertThatThrownBy(() -> tunnel.open().verify(Duration.ofSeconds(5))).isInstanceOf(Exception.class);
      }
    }
    int other = TestClient.freePort();
    try (NodeHarness h =
        NodeHarness.of(SshIn.class).socketsAnyPort()
            .config(Map.of("socket", other + "/tcp", "allowedKeys", TestKeys.publicLine("ed25519")))
            .start()) {
      try (ClientSession s = client.signIn(other, "a", TestKeys.pair("ed25519"), null)) {
        assertThatThrownBy(() -> SftpClientFactory.instance().createSftpClient(s)).isInstanceOf(Exception.class);
      }
    }
  }

  @Test
  void aBusyFlowRefusesTheUploadsCloseInWords() throws Exception {
    engine =
        Engine.builder()
            .classPathNodeTypes(false)
            .nodeTypes(SftpIn.class, TestFlow.Sink.class)
            .ownSecrets(new com.modcron.engine.spi.OwnSecretsStore.InMemory())
            .socketsAnyPort(true, "127.0.0.1", Map.of())
            .inboxBytes(1 << 20) // the inboxes hold less than the file: the flow cannot take it
            .build();
    engine.start();
    List<Node> nodes = new ArrayList<>();
    nodes.add(TestFlow.node("in", "sftp-in", Map.of("socket", port + "/tcp", "allowedKeys", TestKeys.publicLine("ed25519"))));
    nodes.add(TestFlow.node("sink", "ssh-test-sink", Map.of("key", "busy-" + port)));
    String ns = engine.configure().draft().configuration().namespaces().getFirst().id();
    engine.configure().putFlow(new Flow("f", ns, "f", "", nodes, List.of(TestFlow.wire("in", "out", "sink")), List.of()));
    engine.configure().deploy("test");
    awaitListening();
    try (ClientSession s = client.signIn(port, "a", TestKeys.pair("ed25519"), null);
        SftpClient f = SftpClientFactory.instance().createSftpClient(s)) {
      assertThatThrownBy(
              () -> {
                try (OutputStream out = f.write("/big.bin")) {
                  out.write(new byte[2 << 20]);
                }
              })
          .hasMessageContaining("busy, try again");
    }
    assertThat(TestFlow.Sink.of("busy-" + port).poll(300, TimeUnit.MILLISECONDS)).isNull();
  }

  @Test
  void aCallerGoneBeforeTheAnswerSendsSshResponsesMessageToItsErrorOutput() throws Exception {
    var t = new SshResponseKeptTest();
    t.port = port;
    t.client = client;
    t.flow(30);
    engine = t.engine;
    try (ClientSession s = client.signIn(port, "a", TestKeys.pair("ed25519"), null)) {
      var ch = s.createExecChannel("wait");
      ch.open().verify(Duration.ofSeconds(5));
      ch.getInvertedIn().close();
      Thread.sleep(300); // the flow has the command; the client leaves before the answer
      s.close(true);
    }
    Message gone = TestFlow.Sink.of("ssh-in-test-error-" + port).poll(10, TimeUnit.SECONDS);
    assertThat(gone).isNotNull();
    assertThat(gone.error().what()).contains("The caller is gone");
  }

  @Test
  void simulateOpensNoListenerForSshIn() throws Exception {
    try (NodeHarness h =
        NodeHarness.of(SshIn.class).socketsAnyPort()
            .simulating(true)
            .config(Map.of("socket", port + "/tcp", "allowedKeys", TestKeys.publicLine("ed25519")))
            .start()) {
      assertThatThrownBy(() -> client.signIn(port, "a", TestKeys.pair("ed25519"), null)).isInstanceOf(Exception.class);
    }
  }

  @Test
  void theDraftCheckSaysWhatIsWrongInWords() {
    var none = Configs.build(SshIn.Config.class, Map.of());
    assertThat(new SshIn().validate(none, SimulateAndDraftTest.draftWithUpstream(List.of())))
        .extracting(p -> p.field() + ": " + p.message())
        .contains("socket: Choose where this node listens: a socket, or a port such as 2222/tcp.", "allowedKeys: Give at least one public key, or allow a password.");
    var bad = Configs.build(SftpIn.Config.class, Map.of("socket", "2222/tcp", "allowedKeys", "ssh-ed25519 AAAAnot-a-key x\n", "alsoPassword", true));
    assertThat(new SftpIn().validate(bad, SimulateAndDraftTest.draftWithUpstream(List.of())))
        .extracting(p -> p.field())
        .contains("allowedKeys", "user", "password");
  }

  @Test
  void eachListeningNodeDeclaresItsServerAndItsSessionsThreads() {
    // the engine charges each connection; the node declares the server and its sessions' threads
    var c = Configs.build(SftpIn.Config.class, Map.of("socket", "2222/tcp", "mostSessions", 3));
    var needs = new SftpIn().connections(c, com.modcron.node.ServiceView.NONE);
    assertThat(needs).hasSize(1);
    assertThat(needs.getFirst().what()).isEqualTo("ssh-in");
    assertThat(needs.getFirst().platformThreads()).isEqualTo(SshListener.LISTENER_THREADS + 3);
    var cmd = Configs.build(SshIn.Config.class, Map.of("socket", "2222/tcp", "mostSessions", 3));
    assertThat(new SshIn().connections(cmd, com.modcron.node.ServiceView.NONE).getFirst().platformThreads())
        .isEqualTo(SshListener.LISTENER_THREADS);
  }

  void awaitListening() throws Exception {
    long end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
    while (System.nanoTime() < end) {
      try (var s = new java.net.Socket("127.0.0.1", port)) {
        return;
      } catch (java.io.IOException e) {
        Thread.sleep(20);
      }
    }
    throw new AssertionError("not listening");
  }
}
