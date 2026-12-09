// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.EnumSet;
import java.util.List;
import org.apache.sshd.client.channel.ChannelExec;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.file.virtualfs.VirtualFileSystemFactory;
import org.apache.sshd.server.command.Command;
import org.apache.sshd.sftp.client.SftpClient;
import org.apache.sshd.sftp.client.SftpClientFactory;
import org.apache.sshd.sftp.server.SftpSubsystemFactory;
import org.junit.jupiter.api.Test;

/**
 * MINA SSHD's server on channels it is handed: a stand-in for the engine binds, accepts and hands
 * each accepted blocking SocketChannel to {@link HandedChannels.Server#serve} on a virtual thread.
 * The server itself binds nothing. Commands and SFTP work, with MINA's client and OpenSSH's.
 */
class HandedChannelsTest {
  @Test
  void anSshServerRunsOnAcceptedChannelsItIsHanded() throws Exception {
    JdkEd25519.register();
    HandedChannels.Server server = HandedChannels.Server.create();
    var hostKey = GeneratedKeys.parse(GeneratedKeys.newKeyText("h"), "h");
    server.setKeyPairProvider(s -> List.of(hostKey));
    server.setPublickeyAuthenticator((u, k, s) -> AllowedKeys.parse(TestKeys.publicLine("ed25519")).allows(k));
    server.setCommandFactory(
        (ch, cmd) ->
            new Command() {
              OutputStream out;
              org.apache.sshd.server.ExitCallback exit;

              public void setInputStream(java.io.InputStream in) {}

              public void setOutputStream(OutputStream o) {
                out = o;
              }

              public void setErrorStream(OutputStream e) {}

              public void setExitCallback(org.apache.sshd.server.ExitCallback c) {
                exit = c;
              }

              public void start(org.apache.sshd.server.channel.ChannelSession c, org.apache.sshd.server.Environment e)
                  throws java.io.IOException {
                out.write(("handed: " + cmd + "\n").getBytes(StandardCharsets.UTF_8));
                out.flush();
                exit.onExit(0);
              }

              public void destroy(org.apache.sshd.server.channel.ChannelSession c) {}
            });
    Path folder = Files.createTempDirectory("handed");
    server.setSubsystemFactories(List.of(new SftpSubsystemFactory()));
    server.setFileSystemFactory(new VirtualFileSystemFactory(folder));

    // the engine's part: bind, accept, hand over
    try (ServerSocketChannel engine = ServerSocketChannel.open()) {
      engine.bind(new InetSocketAddress("127.0.0.1", 0));
      int port = ((InetSocketAddress) engine.getLocalAddress()).getPort();
      Thread acceptor =
          Thread.ofVirtual()
              .start(
                  () -> {
                    while (engine.isOpen()) {
                      try {
                        SocketChannel c = engine.accept(); // blocking, as handed to the plugin
                        Thread.ofVirtual().start(() -> server.serve(c));
                      } catch (java.io.IOException e) {
                        return;
                      }
                    }
                  });

      try (TestClient client = new TestClient();
          ClientSession s = client.signIn(port, "u", TestKeys.pair("ed25519"), null)) {
        try (ChannelExec ch = s.createExecChannel("hello")) {
          ByteArrayOutputStream out = new ByteArrayOutputStream();
          ch.setOut(out);
          ch.open().verify(Duration.ofSeconds(10));
          ch.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), Duration.ofSeconds(10));
          assertThat(out.toString(StandardCharsets.UTF_8)).isEqualTo("handed: hello\n");
          assertThat(ch.getExitStatus()).isZero();
        }
        // a large SFTP upload: the blocking writes and reads keep up both ways
        byte[] big = new byte[8 << 20];
        new java.util.Random(1).nextBytes(big);
        try (SftpClient f = SftpClientFactory.instance().createSftpClient(s)) {
          try (OutputStream o = f.write("/big.bin")) {
            o.write(big);
          }
          assertThat(f.read("/big.bin").readAllBytes()).isEqualTo(big);
        }
        assertThat(server.served()).isEqualTo(1);
      }

      // OpenSSH's ssh, where the machine has it
      RequiredTools.failIfRequired("ssh");
      if (OpenSshClientsTest.has("ssh")) {
        Path key = folder.resolve("id");
        Files.writeString(key, TestKeys.text("ed25519"));
        Files.setPosixFilePermissions(key, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
        String out =
            OpenSshClientsTest.run(
                List.of("ssh", "-p", String.valueOf(port), "-i", key.toString(), "-F", "/dev/null",
                    "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                    "-o", "BatchMode=yes", "-n", "u@127.0.0.1", "from openssh"),
                null);
        assertThat(out).startsWith("exit 0").contains("handed: from openssh");
      }

      long end = System.nanoTime() + Duration.ofSeconds(5).toNanos();
      while (server.served() > 0 && System.nanoTime() < end) Thread.sleep(20);
      assertThat(server.served()).isZero(); // every session ended, its channel closed
      engine.close();
      acceptor.join(2000);
      server.stop(true);
    }
  }

  /**
   * The engine closes a channel mid-session (a stop): serve() returns promptly and the SSH session
   * is cleaned up, whether its read loop was waiting for data or suspended by the library.
   */
  @Test
  void whenTheEngineClosesTheChannelMidSessionServeReturnsPromptly() throws Exception {
    JdkEd25519.register();
    for (boolean suspended : new boolean[] {false, true}) {
      HandedChannels.Server server = HandedChannels.Server.create();
      var hostKey = GeneratedKeys.parse(GeneratedKeys.newKeyText("h"), "h");
      server.setKeyPairProvider(s -> List.of(hostKey));
      server.setPublickeyAuthenticator((u, k, s) -> true);
      try (ServerSocketChannel engine = ServerSocketChannel.open()) {
        engine.bind(new InetSocketAddress("127.0.0.1", 0));
        int port = ((InetSocketAddress) engine.getLocalAddress()).getPort();
        java.util.concurrent.atomic.AtomicReference<SocketChannel> handed = new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.CountDownLatch served = new java.util.concurrent.CountDownLatch(1);
        Thread.ofVirtual()
            .start(
                () -> {
                  try {
                    SocketChannel c = engine.accept();
                    handed.set(c);
                    server.serve(c);
                    served.countDown();
                  } catch (java.io.IOException e) {
                    // the test fails below
                  }
                });
        try (TestClient client = new TestClient();
            ClientSession s = client.signIn(port, "u", TestKeys.pair("ed25519"), null)) {
          assertThat(server.served()).isEqualTo(1);
          if (suspended) {
            // suspended, then data arrives: the read loop returns from its read and waits, suspended
            server.sessions().forEach(org.apache.sshd.common.io.IoSession::suspendRead);
            s.sendIgnoreMessage(new byte[] {1, 2, 3});
            Thread.sleep(300);
          }
          long t0 = System.nanoTime();
          handed.get().close(); // the engine's stop
          assertThat(served.await(2, java.util.concurrent.TimeUnit.SECONDS)).as("serve returned, suspended=" + suspended).isTrue();
          assertThat(Duration.ofNanos(System.nanoTime() - t0)).isLessThan(Duration.ofSeconds(1));
          assertThat(server.served()).isZero();
          long end = System.nanoTime() + Duration.ofSeconds(5).toNanos();
          while (s.isOpen() && System.nanoTime() < end) Thread.sleep(20);
          assertThat(s.isOpen()).as("the client sees the session end").isFalse();
        }
      }
      server.stop(true);
    }
  }
}
