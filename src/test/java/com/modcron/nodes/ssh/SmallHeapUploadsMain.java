// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.engine.Engine;
import com.modcron.engine.LogQuery;
import com.modcron.engine.configuration.Connection;
import com.modcron.engine.configuration.Flow;
import com.modcron.engine.configuration.Node;
import com.modcron.engine.spi.InMemoryLogRepository;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * A server at a small heap (run with -Xmx and -XX:+ExitOnOutOfMemoryError) with one SFTP In node,
 * and OpenSSH sftp programs (processes of their own, so only the server is in this heap) each
 * uploading a file at once. Prints "read" or "refused" per upload, the node's refusal lines, and
 * "uploads: N"; it exits 0 unless the JVM ran out of memory.
 *
 * <p>Arguments: heap MiB, Largest file MiB, Most sessions, uploads, file MiB.
 */
public final class SmallHeapUploadsMain {
  public static void main(String[] args) throws Exception {
    long heapMib = Long.parseLong(args[0]);
    int largest = Integer.parseInt(args[1]);
    int sessions = Integer.parseInt(args[2]);
    int uploads = Integer.parseInt(args[3]);
    int fileMib = Integer.parseInt(args[4]);
    int port = TestClient.freePort();
    Path dir = Files.createTempDirectory("uploads");
    Path key = dir.resolve("id");
    Files.writeString(key, TestKeys.text("ed25519"));
    Files.setPosixFilePermissions(key, PosixFilePermissions.fromString("rw-------"));
    Path file = dir.resolve("file.bin");
    try (RandomAccessFile f = new RandomAccessFile(file.toFile(), "rw")) {
      f.setLength((long) fileMib << 20);
    }
    var logs = new InMemoryLogRepository(100, 100, 10_000, 100);
    Engine engine =
        Engine.builder()
            .classPathNodeTypes(false)
            .nodeTypes(SftpIn.class, TestFlow.Sink.class)
            .ownSecrets(new com.modcron.engine.spi.OwnSecretsStore.InMemory())
            .socketsAnyPort(true, "127.0.0.1", Map.of())
            .logRepository(logs)
            // as a server at this heap sets it: half the collector's headroom is working memory
            .workBytes(heapMib << 17, heapMib << 17)
            .build();
    engine.start();
    String ns = engine.configure().draft().configuration().namespaces().getFirst().id();
    List<Node> nodes =
        List.of(
            TestFlow.node(
                "up",
                "sftp-in",
                Map.of(
                    "socket", port + "/tcp",
                    "allowedKeys", TestKeys.publicLine("ed25519"),
                    "largestFileMib", largest,
                    "mostSessions", sessions)),
            TestFlow.node("sink", "ssh-test-sink", Map.of("key", "uploads")));
    List<Connection> wires = List.of(TestFlow.wire("up", "out", "sink"));
    engine.configure().putFlow(new Flow("f", ns, "f", "", nodes, wires, List.of()));
    engine.configure().deploy("test");
    SmallHeapServerMain.awaitListening(logs, port);

    List<Process> clients = new ArrayList<>();
    for (int i = 0; i < uploads; i++) {
      Path batch = dir.resolve("batch" + i);
      Files.writeString(batch, "put " + file + " /up" + i + ".bin\n");
      clients.add(
          new ProcessBuilder(
                  "sftp", "-b", batch.toString(), "-P", String.valueOf(port), "-i", key.toString(),
                  "-F", "/dev/null", "-o", "StrictHostKeyChecking=no",
                  "-o", "UserKnownHostsFile=" + dir.resolve("known"), "-o", "BatchMode=yes",
                  "-o", "IdentitiesOnly=yes", "u@127.0.0.1")
              .redirectErrorStream(true)
              .start());
    }
    for (Process p : clients) {
      String out = new String(p.getInputStream().readAllBytes());
      p.waitFor(180, TimeUnit.SECONDS);
      if (p.exitValue() != 0) System.out.println("client: " + out.strip().replace('\n', ' '));
    }
    // the clients are done: the flow has every file that was taken, or will within a moment
    int read = 0;
    var got = TestFlow.Sink.of("uploads");
    while (read < uploads) {
      var m = got.poll(3, TimeUnit.SECONDS);
      if (m == null) break;
      long size = m.attachments().values().iterator().next().size();
      System.out.println(size == (long) fileMib << 20 ? "read" : "short: " + size);
      read++;
    }
    for (int i = read; i < uploads; i++) System.out.println("refused");
    Thread.sleep(200);
    for (var l : logs.lines(LogQuery.all(10_000))) {
      if (l.text().startsWith("Refused")) System.out.println("log: " + l.text());
    }
    System.out.println("uploads: " + uploads);
    engine.shutdown(Duration.ofSeconds(5));
    System.exit(0);
  }
}
