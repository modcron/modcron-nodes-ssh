// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.engine.Engine;
import com.modcron.engine.configuration.Connection;
import com.modcron.engine.configuration.Node;
import com.modcron.engine.configuration.ReplyConnection;
import com.modcron.engine.spi.InMemoryLogRepository;
import com.modcron.testing.ServerJvm;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import org.apache.sshd.client.channel.ChannelShell;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;

/**
 * Run by {@link SmallHeapInteractiveTest} in a JVM of the smallest server (its heap and collector,
 * checked first): a real engine with TWO SSH In nodes in Interactive mode at their defaults, each
 * answered by its reply connector, and Most sessions (4) open on each at once, each sending lines
 * at the 64 KB limit, each answered with the line. Prints one line per session: "answered" when it
 * got every answer and ended with exit code 0, else "refused: " with what it got in words.
 */
public final class SmallHeapInteractiveMain {
  static final int LINES = 3;
  static final int SESSIONS_PER_NODE = 4;

  public static void main(String[] args) throws Exception {
    ServerJvm.requireImageCollector();
    long heapMib = Long.parseLong(args[0]);
    int[] ports = {TestClient.freePort(), TestClient.freePort()};
    var logs = new InMemoryLogRepository(100, 100, 10_000, 100);
    Engine engine =
        Engine.builder()
            .classPathNodeTypes(false)
            .nodeTypes(SshIn.class, InteractiveTest.Chat.class)
            .ownSecrets(new com.modcron.engine.spi.OwnSecretsStore.InMemory())
            .socketsAnyPort(true, "127.0.0.1", Map.of())
            .logRepository(logs)
            // as a server at this heap sets it: half the collector's headroom is working memory
            .workBytes(heapMib << 17, heapMib << 17)
            .build();
    engine.start();
    List<Node> nodes = new ArrayList<>();
    List<Connection> wires = new ArrayList<>();
    List<ReplyConnection> replies = new ArrayList<>();
    for (int i = 0; i < 2; i++) {
      nodes.add(
          TestFlow.node(
              "in" + i,
              "ssh-in",
              Map.of("socket", ports[i] + "/tcp", "allowedKeys", TestKeys.publicLine("ed25519"), "mode", "interactive")));
      nodes.add(TestFlow.node("chat" + i, "ssh-test-chat", Map.of()));
      wires.add(TestFlow.wire("in" + i, "out", "chat" + i));
      replies.add(TestFlow.answer("chat" + i, "in" + i));
    }
    String ns = engine.configure().draft().configuration().namespaces().getFirst().id();
    engine.configure().putFlow(TestFlow.flow(ns, nodes, wires, replies));
    engine.configure().deploy("test");
    for (int port : ports) SmallHeapServerMain.awaitListening(logs, port);

    // each line at the limit: "x" and the session's number, then x up to 64 KB
    List<String> results = java.util.Collections.synchronizedList(new ArrayList<>());
    CountDownLatch start = new CountDownLatch(1);
    List<Thread> threads = new ArrayList<>();
    try (TestClient client = new TestClient()) {
      for (int n = 0; n < 2 * SESSIONS_PER_NODE; n++) {
        int port = ports[n % 2];
        String tag = "s" + n + "-";
        threads.add(
            Thread.ofPlatform()
                .start(
                    () -> {
                      try (ClientSession s = client.signIn(port, "u", TestKeys.pair("ed25519"), null);
                          ChannelShell ch = s.createShellChannel()) {
                        ch.setUsePty(false);
                        ByteArrayOutputStream out = new ByteArrayOutputStream();
                        ByteArrayOutputStream err = new ByteArrayOutputStream();
                        ch.setOut(out);
                        ch.setErr(err);
                        ch.open().verify(Duration.ofSeconds(30));
                        start.await();
                        StringBuilder expected = new StringBuilder();
                        for (int l = 0; l < LINES; l++) {
                          String head = tag + l + "-";
                          String line = head + "x".repeat(LineEditor.MOST_BYTES - head.length());
                          ch.getInvertedIn().write((line + "\n").getBytes(StandardCharsets.UTF_8));
                          ch.getInvertedIn().flush();
                          expected.append("you said: ").append(line).append('\n');
                        }
                        ch.getInvertedIn().close();
                        ch.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), Duration.ofSeconds(90));
                        Integer code = ch.getExitStatus();
                        String got = out.toString(StandardCharsets.UTF_8);
                        results.add(
                            code != null && code == 0 && got.equals(expected.toString())
                                ? "answered"
                                : "refused: " + code + " " + err.toString(StandardCharsets.UTF_8).strip()
                                    + " (" + got.length() + " of " + expected.length() + " characters)");
                      } catch (Exception e) {
                        results.add("refused: " + e);
                      }
                    }));
      }
      start.countDown();
      for (Thread t : threads) t.join(150_000);
    }
    results.forEach(System.out::println);
    // what the nodes said, for a run that was refused
    logs.lines(com.modcron.engine.LogQuery.all(10_000)).forEach(l -> System.out.println("log: " + l.text()));
    System.out.println("sessions: " + results.size());
    System.out.println("waiting after: " + SshIn.waitingNow());
    engine.shutdown(Duration.ofSeconds(5));
    System.exit(0);
  }
}
