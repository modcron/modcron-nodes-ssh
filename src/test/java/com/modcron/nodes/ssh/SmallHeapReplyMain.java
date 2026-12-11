// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.engine.Engine;
import com.modcron.engine.configuration.Connection;
import com.modcron.engine.configuration.Node;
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
import org.apache.sshd.client.channel.ChannelExec;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;

/**
 * Run by {@link SmallHeapReplyTest} in a JVM of the smallest server (its heap and collector, checked
 * first): a real engine with an SSH In node whose answer is wired back to its reply connector, sent
 * TWO commands at once, each with standard input at the default Largest input (1 MiB), each
 * answered with that input as its standard output. Prints one line per command: "answered" when
 * the client got all of it with exit code 0, else "refused: " with the exit code and words.
 */
public final class SmallHeapReplyMain {
  public static void main(String[] args) throws Exception {
    ServerJvm.requireImageCollector();
    long heapMib = Long.parseLong(args[0]);
    int port = TestClient.freePort();
    var logs = new InMemoryLogRepository(100, 100, 10_000, 100);
    Engine engine =
        Engine.builder()
            .classPathNodeTypes(false)
            .nodeTypes(SshIn.class, SshInTest.Echo.class)
            .ownSecrets(new com.modcron.engine.spi.OwnSecretsStore.InMemory())
            .socketsAnyPort(true, "127.0.0.1", Map.of())
            .logRepository(logs)
            // as a server at this heap sets it: half the collector's headroom is working memory
            .workBytes(heapMib << 17, heapMib << 17)
            .build();
    engine.start();
    List<Node> nodes =
        List.of(
            TestFlow.node("in", "ssh-in", Map.of("socket", port + "/tcp", "allowedKeys", TestKeys.publicLine("ed25519"))),
            TestFlow.node("echo", "ssh-test-echo", Map.of()));
    List<Connection> wires = List.of(TestFlow.wire("in", "out", "echo"));
    String ns = engine.configure().draft().configuration().namespaces().getFirst().id();
    engine.configure().putFlow(TestFlow.flow(ns, nodes, wires, List.of(TestFlow.answer("echo", "in"))));
    engine.configure().deploy("test");
    SmallHeapServerMain.awaitListening(logs, port);

    String input = "x".repeat((1 << 20) - 64); // within the default Largest input of 1 MiB
    String expected = "you said: echo / " + input + "\n";
    List<String> lines = java.util.Collections.synchronizedList(new ArrayList<>());
    CountDownLatch start = new CountDownLatch(1);
    List<Thread> threads = new ArrayList<>();
    try (TestClient client = new TestClient()) {
      for (int i = 0; i < 2; i++) {
        threads.add(
            Thread.ofPlatform()
                .start(
                    () -> {
                      try (ClientSession s = client.signIn(port, "u", TestKeys.pair("ed25519"), null);
                          ChannelExec ch = s.createExecChannel("echo")) {
                        ByteArrayOutputStream out = new ByteArrayOutputStream();
                        ByteArrayOutputStream err = new ByteArrayOutputStream();
                        ch.setOut(out);
                        ch.setErr(err);
                        ch.open().verify(Duration.ofSeconds(30));
                        start.await();
                        ch.getInvertedIn().write(input.getBytes(StandardCharsets.UTF_8));
                        ch.getInvertedIn().close();
                        ch.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), Duration.ofSeconds(90));
                        Integer code = ch.getExitStatus();
                        lines.add(
                            code != null && code == 0 && out.toString(StandardCharsets.UTF_8).equals(expected)
                                ? "answered"
                                : "refused: " + code + " " + err.toString(StandardCharsets.UTF_8).strip());
                      } catch (Exception e) {
                        lines.add("refused: " + e.getMessage());
                      }
                    }));
      }
      start.countDown();
      for (Thread t : threads) t.join(120_000);
    }
    lines.forEach(System.out::println);
    System.out.println("answers: " + lines.size());
    System.out.println("waiting after: " + SshIn.waitingNow());
    engine.shutdown(Duration.ofSeconds(5));
    System.exit(0);
  }
}
