// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.engine.Connections;
import com.modcron.node.Message;
import com.modcron.testing.TestServices;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The SSH connection: shared by the nodes of one service setting, made again after a drop, an
 * alarm while the server cannot be reached, and the server's connections share.
 */
class ConnectionTest {
  TestServer server;
  Path data;
  long unit;

  @BeforeEach
  void up() throws Exception {
    unit = SshConnections.unitMillis;
    SshConnections.unitMillis = 50;
    server = new TestServer(TestServer.tempFolder("files"));
    data = TestServer.tempFolder("data");
  }

  @AfterEach
  void down() throws Exception {
    SshConnections.unitMillis = unit;
    server.close();
  }

  static Map.Entry<String, Map<String, Object>> node(String type, Map<String, Object> config) {
    return Map.entry(type, config);
  }

  TestFlow flow(TestServices services, Map<String, Map.Entry<String, Map<String, Object>>> nodes) {
    return new TestFlow(services, data, b -> {}, nodes);
  }

  @Test
  void nodesOfOneServiceSettingShareOneSshConnection() throws Exception {
    var nodes = new LinkedHashMap<String, Map.Entry<String, Map<String, Object>>>();
    nodes.put("a", node("ssh-command", Map.of("service", "box", "command", "echo a")));
    nodes.put("b", node("ssh-command", Map.of("service", "box", "command", "echo b")));
    nodes.put("c", node("sftp", Map.of("service", "box", "operation", "list", "path", "/")));
    // the same settings under another name are the same SSH connection too
    nodes.put("d", node("ssh-command", Map.of("service", "same", "command", "echo d")));
    // another sign-in is another SSH connection
    nodes.put("e", node("ssh-command", Map.of("service", "key", "command", "echo e")));
    TestServices services =
        new TestServices()
            .service("box", server.withPassword())
            .service("same", server.withPassword())
            .service("key", server.service(TestServer.key("ed25519"), null, null));
    try (TestFlow f = flow(services, nodes)) {
      f.send("{}");
      for (String n : new String[] {"a", "b", "c", "d", "e"}) {
        assertThat(f.next(n, "out", Duration.ofSeconds(20))).as(n).isNotNull();
      }
      assertThat(server.signIns.get()).as("sign-ins").isEqualTo(2);
      assertThat(server.sessions()).as("sessions %s", server.server.getActiveSessions()).isEqualTo(2);
    }
    // stopping the nodes closes the SSH connections
    long end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
    while (server.sessions() > 0 && System.nanoTime() < end) Thread.sleep(20);
    assertThat(server.sessions()).isZero();
    assertThat(SshConnections.open()).isZero();
  }

  @Test
  void aDroppedConnectionIsMadeAgainAndTheNextMessageRuns() throws Exception {
    var nodes = new LinkedHashMap<String, Map.Entry<String, Map<String, Object>>>();
    nodes.put("a", node("ssh-command", Map.of("service", "box", "command", "echo a")));
    try (TestFlow f = flow(new TestServices().service("box", server.withPassword()), nodes)) {
      f.send("{}");
      assertThat(f.next("a", "out", Duration.ofSeconds(20))).isNotNull();
      Thread.sleep(SshConnections.STABLE_SECONDS * SshConnections.unitMillis + 200);
      server.dropAll();
      // wait for the connection to be made again before the next message: sent earlier, under load,
      // it could go out on the dropped connection before the client noticed the drop, and a
      // command that may have been sent is never sent again (an error, not "out")
      long end = System.nanoTime() + Duration.ofSeconds(20).toNanos();
      while ((server.signIns.get() < 2 || server.sessions() != 1) && System.nanoTime() < end) {
        Thread.sleep(20);
      }
      assertThat(server.signIns.get()).as("signed in again").isEqualTo(2);
      f.send("{}");
      Message again = f.next("a", "out", Duration.ofSeconds(20));
      assertThat(again).isNotNull();
      assertThat(again.payload().path("stdout").asString()).isEqualTo("a\n");
      assertThat(server.signIns.get()).isEqualTo(2);
      assertThat(server.commands).containsExactly("echo a", "echo a");
      // a drop after the connection stayed up is made good at once: no alarm
      assertThat(f.alarm("a")).isNull();
    }
  }

  @Test
  void anUnreachableServerIsAnAlarmInWordsUntilItIsBack() throws Exception {
    int port = server.port();
    server.close();
    var nodes = new LinkedHashMap<String, Map.Entry<String, Map<String, Object>>>();
    nodes.put("a", node("ssh-command", Map.of("service", "box", "command", "echo a")));
    SshService svc = new SshService("127.0.0.1", port, TestServer.USER, null, null, TestServer.PASSWORD, false, null, false);
    try (TestFlow f = flow(new TestServices().service("box", svc), nodes)) {
      String alarm = f.awaitAlarm("a", Duration.ofSeconds(10));
      assertThat(alarm).contains("Could not connect to 127.0.0.1:" + port + ": the connection was refused");
      assertThat(alarm).doesNotContain(TestServer.PASSWORD);
      f.send("{}");
      Message err = f.next("a", "error", Duration.ofSeconds(20));
      assertThat(err.error().what()).contains("the connection was refused").contains("Trying again in");
      // the server comes back on the same port: the alarm ends and messages run
      server = new TestServer(TestServer.tempFolder("files"), port);
      long end = System.nanoTime() + Duration.ofSeconds(20).toNanos();
      while (f.alarm("a") != null && System.nanoTime() < end) Thread.sleep(20);
      assertThat(f.alarm("a")).isNull();
      f.send("{}");
      assertThat(f.next("a", "out", Duration.ofSeconds(20))).isNotNull();
    }
  }

  @Test
  void aConnectionsShareWithNoRoomIsAnAlarmNamingTheSettingAndATryLater() throws Exception {
    var nodes = new LinkedHashMap<String, Map.Entry<String, Map<String, Object>>>();
    nodes.put("a", node("ssh-command", Map.of("service", "box", "command", "echo a")));
    Connections share = new Connections(64 * 1024, 256);
    try (TestFlow f =
        new TestFlow(
            new TestServices().service("box", server.withPassword()),
            data,
            b -> b.connections(share),
            nodes)) {
      String alarm = f.awaitAlarm("a", Duration.ofSeconds(10));
      assertThat(alarm).contains("no room for the SSH connection").contains("modcron.connections.memory");
      f.send("{}");
      Message err = f.next("a", "error", Duration.ofSeconds(20));
      assertThat(err.error().what()).contains("no room for the SSH connection").contains("Trying again in");
      assertThat(server.sessions()).isZero();
      assertThat(server.commands).isEmpty();
      // the share grows: the next try connects
      share.resize(16 * 1024 * 1024);
      long end = System.nanoTime() + Duration.ofSeconds(20).toNanos();
      while (f.alarm("a") != null && System.nanoTime() < end) Thread.sleep(20);
      f.send("{}");
      assertThat(f.next("a", "out", Duration.ofSeconds(20))).isNotNull();
    }
  }
}
