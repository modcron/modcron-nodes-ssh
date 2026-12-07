// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.testing.NodeHarness;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * What a listening node's sessions hold, measured on the server's side alone: 16 SFTP sessions
 * opened by the OpenSSH sftp program (another process, so only the server's heap is in this JVM),
 * against the engine's charge per connection, and the server's platform threads. Skipped where the
 * machine has no sftp program.
 */
class ListenerMemoryTest {
  static final int N = 16;

  @Test
  void aSessionHoldsNoMoreThanTheEngineChargesForIt() throws Exception {
    org.junit.jupiter.api.Assumptions.assumeTrue(OpenSshClientsTest.has("sftp"), "no sftp program here");
    int port = TestClient.freePort();
    java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("mem");
    java.nio.file.Path key = dir.resolve("id");
    java.nio.file.Files.writeString(key, TestKeys.text("ed25519"));
    java.nio.file.Files.setPosixFilePermissions(key, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
    try (NodeHarness h =
        NodeHarness.of(SftpIn.class)
            .socketsAnyPort()
            .config(Map.of("socket", port + "/tcp", "allowedKeys", TestKeys.publicLine("ed25519"), "mostSessions", N + 1))
            .start()) {
      Logs.await(h, "Listening for SFTP uploads");
      List<Process> clients = new ArrayList<>();
      try {
        clients.add(sftp(port, key, dir)); // a first one: classes loaded, caches warm
        Thread.sleep(1500);
        SshMemoryTest.settle();
        long before = SshMemoryTest.heap();
        for (int i = 0; i < N; i++) clients.add(sftp(port, key, dir));
        long end = System.nanoTime() + java.time.Duration.ofSeconds(20).toNanos();
        long threads = 0;
        while (System.nanoTime() < end) {
          threads = sftpThreads();
          if (threads >= N + 1) break;
          Thread.sleep(100);
        }
        Thread.sleep(500);
        SshMemoryTest.settle();
        long per = (SshMemoryTest.heap() - before) / N;
        System.out.println("LISTENERMEMORY per session (server side): " + per + " bytes; SFTP session threads " + threads);
        assertThat(threads).as("one platform thread per SFTP session, as declared").isEqualTo(N + 1);
        assertThat(per).isLessThanOrEqualTo(32 * 1024 + SshListener.SESSION_BUFFER_BYTES);
      } finally {
        for (Process p : clients) {
          p.getOutputStream().close();
          p.destroy();
        }
      }
    }
  }

  /** An sftp client signed in and waiting for commands on its standard input. */
  static Process sftp(int port, java.nio.file.Path key, java.nio.file.Path dir) throws Exception {
    return new ProcessBuilder(
            "sftp", "-P", String.valueOf(port), "-i", key.toString(), "-F", "/dev/null",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + dir.resolve("known"),
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "u@127.0.0.1")
        .redirectErrorStream(true)
        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
        .start();
  }

  static long sftpThreads() {
    return Thread.getAllStackTraces().keySet().stream()
        .filter(t -> !t.isVirtual() && t.getName().contains("SftpSubsystem"))
        .count();
  }
}
