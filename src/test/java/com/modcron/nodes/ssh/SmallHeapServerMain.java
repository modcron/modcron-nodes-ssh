// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.engine.Engine;
import com.modcron.engine.LogQuery;
import com.modcron.engine.configuration.Connection;
import com.modcron.engine.configuration.Flow;
import com.modcron.engine.configuration.Node;
import com.modcron.engine.spi.InMemoryLogRepository;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.apache.sshd.client.channel.ChannelExec;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.sftp.client.SftpClient;
import org.apache.sshd.sftp.client.SftpClientFactory;

/**
 * Run by {@link SmallHeapTest} in a JVM of its own with a small heap: a real engine with TWO SFTP In
 * nodes, each sent a 16 MiB file at once (the default largest), and an SSH In node sent a burst of
 * commands answered by SSH Response, all on loopback. Prints one line per upload ("read" when the
 * flow has the whole file, or "refused: " and the client's words) and per command ("answered" or
 * "refused: " and the exit code and words).
 */
public final class SmallHeapServerMain {
  static final int BURST = 8;

  public static void main(String[] args) throws Exception {
    long heapMib = Long.parseLong(args[0]);
    int[] ports = {TestClient.freePort(), TestClient.freePort(), TestClient.freePort()};
    String keys = TestKeys.publicLine("ed25519");
    var logs = new InMemoryLogRepository(100, 100, 10_000, 100);
    Engine engine =
        Engine.builder()
            .classPathNodeTypes(false)
            .nodeTypes(SftpIn.class, SshIn.class, SshResponse.class, SshInTest.Echo.class, TestFlow.Sink.class)
            .ownSecrets(new com.modcron.engine.spi.OwnSecretsStore.InMemory())
            .socketsAnyPort(true, "127.0.0.1", Map.of())
            .logRepository(logs)
            // as a server at this heap sets it: half the collector's headroom is working memory
            .workBytes(heapMib << 17, heapMib << 17)
            .build();
    engine.start();
    List<Node> nodes = new ArrayList<>();
    List<Connection> wires = new ArrayList<>();
    for (int i = 0; i < 2; i++) {
      nodes.add(TestFlow.node("up" + i, "sftp-in", Map.of("socket", ports[i] + "/tcp", "allowedKeys", keys)));
      nodes.add(TestFlow.node("sink" + i, "ssh-test-sink", Map.of("key", "heap-up" + i)));
      wires.add(TestFlow.wire("up" + i, "out", "sink" + i));
    }
    nodes.add(TestFlow.node("cmd", "ssh-in", Map.of("socket", ports[2] + "/tcp", "allowedKeys", keys, "mostSessions", BURST)));
    nodes.add(TestFlow.node("echo", "ssh-test-echo", Map.of()));
    nodes.add(TestFlow.node("resp", "ssh-response", Map.of()));
    wires.add(TestFlow.wire("cmd", "out", "echo"));
    wires.add(TestFlow.wire("echo", "out", "resp"));
    String ns = engine.configure().draft().configuration().namespaces().getFirst().id();
    engine.configure().putFlow(new Flow("f", ns, "f", "", nodes, wires, List.of()));
    engine.configure().deploy("test");
    for (int p : ports) awaitListening(logs, p);

    List<String> lines = java.util.Collections.synchronizedList(new ArrayList<>());
    List<Thread> threads = new ArrayList<>();
    try (TestClient client = new TestClient()) {
      for (int i = 0; i < 2; i++) {
        int n = i;
        threads.add(
            Thread.ofPlatform()
                .start(
                    () -> {
                      try (ClientSession s = client.signIn(ports[n], "u", TestKeys.pair("ed25519"), null);
                          SftpClient f = SftpClientFactory.instance().createSftpClient(s);
                          OutputStream out = f.write("/big" + n + ".bin")) {
                        byte[] block = new byte[1 << 20];
                        for (int k = 0; k < 16; k++) out.write(block);
                      } catch (Exception e) {
                        lines.add("refused: " + e.getMessage());
                        return;
                      }
                      try {
                        var m = TestFlow.Sink.of("heap-up" + n).poll(60, TimeUnit.SECONDS);
                        lines.add(m != null && m.attachments().values().iterator().next().size() == 16L << 20 ? "read" : "lost");
                      } catch (InterruptedException e) {
                        lines.add("lost");
                      }
                    }));
      }
      for (int i = 0; i < BURST; i++) {
        threads.add(
            Thread.ofPlatform()
                .start(
                    () -> {
                      try (ClientSession s = client.signIn(ports[2], "u", TestKeys.pair("ed25519"), null);
                          ChannelExec ch = s.createExecChannel("hello")) {
                        ByteArrayOutputStream out = new ByteArrayOutputStream();
                        ByteArrayOutputStream err = new ByteArrayOutputStream();
                        ch.setOut(out);
                        ch.setErr(err);
                        ch.open().verify(Duration.ofSeconds(30));
                        ch.getInvertedIn().close();
                        ch.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), Duration.ofSeconds(60));
                        Integer code = ch.getExitStatus();
                        lines.add(
                            code != null && code == 0 && out.toString(StandardCharsets.UTF_8).contains("you said: hello")
                                ? "answered"
                                : "refused: " + code + " " + err.toString(StandardCharsets.UTF_8).strip());
                      } catch (Exception e) {
                        lines.add("refused: " + e.getMessage());
                      }
                    }));
      }
      for (Thread t : threads) t.join(120_000);
    }
    lines.forEach(System.out::println);
    System.out.println("answers: " + lines.size());
    engine.shutdown(Duration.ofSeconds(5));
    System.exit(0);
  }

  /**
   * Waits for the node listening on this port to say so in its log. No connection is made to find
   * out: a connection is one of the node's sessions until the server has seen it close (later
   * still on a busy machine), and the engine turns connections past Most sessions away at accept,
   * so a probe could take the place of a client the test sends next.
   */
  static void awaitListening(InMemoryLogRepository logs, int port) throws Exception {
    String said = " on " + port + "/tcp.";
    long end = System.nanoTime() + Duration.ofSeconds(20).toNanos();
    while (System.nanoTime() < end) {
      for (var l : logs.lines(LogQuery.all(10_000))) {
        if (l.text().startsWith("Listening for ") && l.text().endsWith(said)) return;
      }
      Thread.sleep(20);
    }
    throw new IllegalStateException("not listening on " + port);
  }

  /**
   * Waits until a connection to this port is accepted. The connection counts as one of the node's
   * sessions for a while after: only where the next clients leave room for it.
   */
  static void awaitListening(int port) throws Exception {
    long end = System.nanoTime() + Duration.ofSeconds(20).toNanos();
    while (System.nanoTime() < end) {
      try (var s = new java.net.Socket("127.0.0.1", port)) {
        return;
      } catch (java.io.IOException e) {
        Thread.sleep(20);
      }
    }
    throw new IllegalStateException("not listening on " + port);
  }
}
