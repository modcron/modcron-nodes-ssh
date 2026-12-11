// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.engine.Engine;
import com.modcron.engine.EngineBuilder;
import com.modcron.engine.configuration.Connection;
import com.modcron.engine.configuration.Flow;
import com.modcron.engine.configuration.Node;
import com.modcron.node.Field;
import com.modcron.node.Message;
import com.modcron.node.NodeHost;
import com.modcron.node.NodeType;
import com.modcron.node.Outputs;
import com.modcron.node.ProcessNode;
import com.modcron.node.TriggerHost;
import com.modcron.node.TriggerNode;
import com.modcron.testing.TestServices;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import tools.jackson.databind.json.JsonMapper;

/**
 * A real engine with several SSH nodes in one flow, for what one node under {@code NodeHarness}
 * cannot show: nodes sharing an SSH connection, and the server's connections share. A start
 * trigger sends to every node; each node's outputs go to sinks named after it.
 */
final class TestFlow implements AutoCloseable {
  static final JsonMapper JSON = JsonMapper.builder().build();

  final Engine engine;
  private final String prefix = "flow" + System.nanoTime() + "-";

  /** A trigger whose host the test uses to send. */
  @NodeType(id = "ssh-test-start", name = "Start")
  public static class Start implements TriggerNode<Start.Config> {
    static final Map<String, TriggerHost<Config>> HOSTS = new ConcurrentHashMap<>();

    public record Config(@Field String key) {}

    @Override
    public void start(TriggerHost<Config> host) {
      HOSTS.put(host.config().key(), host);
    }
  }

  /** Collects what reaches it, by its key. */
  @NodeType(id = "ssh-test-sink", name = "Sink")
  public static class Sink implements ProcessNode<Sink.Config> {
    static final Map<String, LinkedBlockingQueue<Message>> GOT = new ConcurrentHashMap<>();

    public record Config(@Field String key) {}

    @Override
    public com.modcron.node.Facts facts(Config c) {
      return com.modcron.node.Facts.none(); // plain: the draft check's rules see through it
    }

    static LinkedBlockingQueue<Message> of(String key) {
      return GOT.computeIfAbsent(key, k -> new LinkedBlockingQueue<>());
    }

    @Override
    public Outputs onMessage(Message in, NodeHost<Config> host) {
      of(host.config().key()).add(in);
      return Outputs.none();
    }
  }

  /**
   * An engine with these SSH nodes (id to type and config), all fed by one start trigger.
   *
   * @param more what else the engine is built with (the connections share, working memory)
   */
  TestFlow(
      TestServices services,
      java.nio.file.Path pluginData,
      Consumer<EngineBuilder> more,
      Map<String, Map.Entry<String, Map<String, Object>>> nodes) {
    EngineBuilder b =
        Engine.builder()
            .classPathNodeTypes(false)
            .nodeTypes(Start.class, Sink.class, SshCommand.class, Sftp.class)
            .pluginData(pluginData)
            // a node opening a connection its type does not declare fails here, as in NodeHarness
            .checkConnectionNeeds(true);
    services.configure(b);
    more.accept(b);
    engine = b.build();
    engine.start();
    services.started(engine);
    List<Node> all = new ArrayList<>();
    List<Connection> wires = new ArrayList<>();
    all.add(node("start", "ssh-test-start", Map.of("key", prefix)));
    nodes.forEach(
        (id, typeAndConfig) -> {
          all.add(node(id, typeAndConfig.getKey(), typeAndConfig.getValue()));
          wires.add(wire("start", "out", id));
          for (String out : List.of("out", "error")) {
            String sink = "sink-" + id + "-" + out;
            all.add(node(sink, "ssh-test-sink", Map.of("key", prefix + id + "-" + out)));
            wires.add(wire(id, out, sink));
          }
        });
    String ns = engine.configure().draft().configuration().namespaces().getFirst().id();
    engine.configure().putFlow(new Flow("f", ns, "f", "", all, wires, List.of()));
    engine.configure().deploy("test");
    long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
    while (Start.HOSTS.get(prefix) == null && System.nanoTime() < end) {
      sleep(10);
    }
  }

  /** Adds one more SSH node to the flow, fed by the start trigger, and deploys. */
  void addNode(String id, String type, Map<String, Object> config) {
    var flow =
        engine.configure().draft().configuration().namespaces().stream()
            .flatMap(n -> n.flows().stream())
            .filter(fl -> fl.id().equals("f"))
            .findFirst()
            .orElseThrow();
    List<Node> all = new ArrayList<>(flow.nodes());
    List<Connection> wires = new ArrayList<>(flow.connections());
    all.add(node(id, type, config));
    wires.add(wire("start", "out", id));
    for (String out : List.of("out", "error")) {
      String sink = "sink-" + id + "-" + out;
      all.add(node(sink, "ssh-test-sink", Map.of("key", prefix + id + "-" + out)));
      wires.add(wire(id, out, sink));
    }
    engine.configure().putFlow(new Flow("f", flow.namespaceId(), "f", "", all, wires, List.of()));
    engine.configure().deploy("test");
  }

  /** Sends this payload from the start trigger to every node. */
  void send(String payloadJson) {
    TriggerHost<Start.Config> host = Start.HOSTS.get(prefix);
    host.emit("out", host.newMessage(JSON.readTree(payloadJson)));
  }

  /** The next message out of a node's output (out or error), within the time. */
  Message next(String node, String output, Duration within) throws InterruptedException {
    return Sink.of(prefix + node + "-" + output).poll(within.toMillis(), TimeUnit.MILLISECONDS);
  }

  /** The node's alarm text now, or null. */
  String alarm(String node) {
    return engine.monitor().alarms().stream()
        .filter(a -> "node".equals(a.kind()) && node.equals(a.nodeId()))
        .map(com.modcron.engine.Alarm::text)
        .findFirst()
        .orElse(null);
  }

  String awaitAlarm(String node, Duration within) {
    long end = System.nanoTime() + within.toNanos();
    String a;
    while ((a = alarm(node)) == null && System.nanoTime() < end) sleep(20);
    return a;
  }

  static Node node(String id, String type, Object config) {
    return new Node(id, null, id, type, JSON.valueToTree(config), null, null);
  }

  static Connection wire(String from, String output, String to) {
    return new Connection(
        from + "-" + output + "-" + to, new Connection.From(from, output), new Connection.To(to));
  }

  /** Wires a node's output back to SSH In's reply connector: its message answers the command. */
  static com.modcron.engine.configuration.ReplyConnection answer(String from, String sshIn) {
    return new com.modcron.engine.configuration.ReplyConnection(
        from + "-answers-" + sshIn,
        new com.modcron.engine.configuration.ReplyConnection.From(from, "out"),
        new com.modcron.engine.configuration.ReplyConnection.To(sshIn, "reply"),
        null);
  }

  /** A flow with these nodes, connections and connections to reply connectors. */
  static Flow flow(
      String ns,
      List<Node> nodes,
      List<Connection> wires,
      List<com.modcron.engine.configuration.ReplyConnection> replies) {
    return new Flow(
        "f", ns, "f", "", nodes, wires, List.of(), List.of(), null, null, List.of(), replies);
  }

  static void sleep(long millis) {
    try {
      Thread.sleep(millis);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }

  @Override
  public void close() {
    engine.shutdown(Duration.ofSeconds(5));
  }
}
