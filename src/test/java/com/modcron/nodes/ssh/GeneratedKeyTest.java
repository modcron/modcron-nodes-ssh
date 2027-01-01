// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.modcron.engine.NodeTester;
import com.modcron.engine.SimulationResult;
import com.modcron.engine.spi.OwnSecretsStore;
import com.modcron.node.Message;
import com.modcron.node.NodeError;
import com.modcron.node.OwnSecrets;
import com.modcron.testing.NodeHarness;
import com.modcron.testing.TestServices;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A key Modcron generates for a service, kept in the service's own secrets: no key is an alarm
 * until generate-key; the key signs in once its public key is authorized; replace-key makes the old
 * one no longer used; a server service's key is written only by an action with a whole-server level;
 * a key the operator deleted is "No key yet" again; version 0.1's key file is moved into the
 * secrets file; no key material reaches a log line or the configuration; simulate makes none.
 */
class GeneratedKeyTest {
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

  SshService generated() {
    return new SshService("127.0.0.1", server.port(), TestServer.USER, null, null, null, true, null, false);
  }

  NodeHarness command() {
    return NodeHarness.of(SshCommand.class)
        .service("box", generated())
        .pluginData(data)
        .config(Map.of("service", "box", "command", "whoami"))
        .start();
  }

  /** The public key line the node log shows after the text, waiting for it. */
  static String publicLineAfter(NodeHarness h, String text) throws Exception {
    String all = Logs.await(h, text);
    var m =
        java.util.regex.Pattern.compile(
                java.util.regex.Pattern.quote(text) + ".*?(ssh-ed25519 \\S+ modcron-\\S+)")
            .matcher(all);
    String last = null;
    while (m.find()) last = m.group(1);
    assertThat(last).as(all).isNotNull();
    return last;
  }

  static void awaitAlarm(NodeHarness h, String part) throws InterruptedException {
    long end = System.nanoTime() + Duration.ofSeconds(30).toNanos();
    while (System.nanoTime() < end) {
      var a = h.alarm();
      if (a != null && a.text().contains(part)) return;
      Thread.sleep(20);
    }
    var a = h.alarm();
    assertThat(a == null ? null : a.text()).contains(part);
  }

  /**
   * Drops the server's sessions until the alarm says so: a connection made again between the key
   * being replaced and the drop (on the machine's own schedule) is on whatever key it read, so one
   * drop is not a promise of a new sign-in; each drop that finds a session ends it, and the next
   * sign-in reads the key as it is now.
   */
  static void dropUntilAlarm(TestServer server, NodeHarness h, String part)
      throws InterruptedException {
    long end = System.nanoTime() + Duration.ofSeconds(60).toNanos();
    while (System.nanoTime() < end) {
      server.dropAll();
      for (int i = 0; i < 25; i++) {
        var a = h.alarm();
        if (a != null && a.text().contains(part)) return;
        Thread.sleep(20);
      }
    }
    awaitAlarm(h, part);
  }

  static void awaitNoAlarm(NodeHarness h) throws InterruptedException {
    long end = System.nanoTime() + Duration.ofSeconds(30).toNanos();
    while (h.alarm() != null && System.nanoTime() < end) Thread.sleep(20);
    assertThat(h.alarm()).isNull();
  }

  @Test
  void noKeyIsAnAlarmUntilGeneratedThenTheKeySignsInOnceAuthorized() throws Exception {
    try (NodeHarness h = command()) {
      assertThat(h.awaitAlarm().text()).startsWith("No key yet: generate one.");
      h.action("generate-key");
      String line = publicLineAfter(h, "Generated a key for service 'box'");
      assertThat(line).startsWith("ssh-ed25519 AAAA").endsWith(" modcron-box");
      // kept in the service's own secrets
      assertThat(h.ownSecrets("box").get(GeneratedKeys.NAME)).startsWith("-----BEGIN OPENSSH PRIVATE KEY-----");
      awaitAlarm(h, "refused the sign-in as alice (tried the generated key)");
      server.authorize(line);
      awaitNoAlarm(h);
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("alice\n");
      // a second generate is refused in words: the key stays
      assertThatThrownBy(() -> h.action("generate-key")).hasMessageContaining("has a generated key already");
      awaitAlarm(h, "has a generated key already");
      h.action("show-public-key");
      assertThat(publicLineAfter(h, "The public key of service 'box'")).isEqualTo(line);
      assertThat(h.log()).anyMatch(l -> l.endsWith(": " + line));
    }
  }

  @Test
  void replaceKeyMakesANewKeyAndTheOldOneNoLongerSignsIn() throws Exception {
    try (NodeHarness h = command()) {
      h.action("generate-key");
      String old = publicLineAfter(h, "Generated a key for service 'box'");
      server.authorize(old);
      awaitNoAlarm(h);
      // the connection is up on the old key before it is replaced: dropped while it was still being
      // made (a loaded machine), it would come up on the old key after the drop, and stay
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("alice\n");
      h.action("replace-key");
      String fresh = publicLineAfter(h, "Replaced the key for service 'box'");
      assertThat(fresh).isNotEqualTo(old);
      dropUntilAlarm(server, h, "refused the sign-in as alice (tried the generated key)");
      h.send("{}");
      assertThat(h.next("error", Duration.ofSeconds(60)).error().what()).contains("refused the sign-in");
      server.authorize(fresh);
      awaitNoAlarm(h);
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("alice\n");
    }
  }

  @Test
  void aServerServicesKeyIsWrittenOnlyByAnActionWithAWholeServerLevel() throws Exception {
    try (NodeHarness h = command()) {
      // the harness's services are the server's: an action without a whole-server level is refused.
      // Older servers end the sentence with "key", newer ones with "level": match what both say
      String refused = "what it keeps is written only by an action called with a whole-server ";
      assertThatThrownBy(() -> h.perform("generate-key")).hasMessageContaining(refused);
      // said in the log (the alarm too, until the SSH connection's next try says "No key yet" again)
      Logs.await(h, refused);
      assertThat(h.ownSecrets("box")).isEmpty();
      h.action("generate-key");
      assertThat(h.ownSecrets("box")).containsKey(GeneratedKeys.NAME);
      assertThatThrownBy(() -> h.perform("replace-key")).hasMessageContaining(refused);
    }
  }

  @Test
  void noKeyMaterialReachesALogLineOrTheConfiguration() throws Exception {
    try (NodeHarness h = command()) {
      h.action("generate-key");
      String line = publicLineAfter(h, "Generated a key for service 'box'");
      server.authorize(line);
      awaitNoAlarm(h);
      h.send("{}");
      h.next("out");
      h.action("show-public-key");
      Logs.await(h, "The public key of service 'box'");
      String text = h.ownSecrets("box").get(GeneratedKeys.NAME);
      List<String> body = text.lines().filter(l -> !l.startsWith("-----") && l.length() > 16).toList();
      assertThat(body).isNotEmpty();
      String logs = String.join("\n", h.log());
      String config = TestFlow.JSON.writeValueAsString(h.engine().configure().draft().configuration());
      for (String b : body) {
        assertThat(logs).doesNotContain(b);
        assertThat(config).doesNotContain(b);
      }
      // the configuration (what an export is made of) holds only the switch, not even the public key
      assertThat(config).contains("\"generatedKey\":true").doesNotContain(line.split(" ")[1]);
      // and nothing in the plugin's data folder: only the remembered host key
      try (Stream<Path> files = Files.walk(data)) {
        assertThat(files.filter(Files::isRegularFile).map(p -> p.getFileName().toString()))
            .containsExactly(HostKeys.FILE);
      }
    }
  }

  @Test
  void simulateMakesNoKeyAndConnectsToNothing() throws Exception {
    SimulationResult r =
        NodeTester.of(SshCommand.class)
            .setUp(new TestServices().service("box", generated()))
            .run("{\"service\": \"box\", \"command\": \"whoami\"}", "{}");
    assertThat(r.error()).isNull();
    assertThat(r.outputs().getFirst().message().payload().path("simulated").asBoolean()).isTrue();
    try (NodeHarness h =
        NodeHarness.of(SshCommand.class)
            .service("box", generated())
            .pluginData(data)
            .simulating(true)
            .config(Map.of("service", "box", "command", "whoami"))
            .start()) {
      h.action("generate-key");
      h.send("{}");
      assertThat(h.next("out").payload().path("simulated").asBoolean()).isTrue();
      assertThat(h.ownSecrets("box")).isEmpty();
    }
    assertThat(server.sessions()).isZero();
    assertThat(server.commands).isEmpty();
  }

  // a real engine with a store the test can change: an operator's delete, a namespace service

  /** The engine's in-memory store, remembering whose spaces were written, for the test to read. */
  static final class Store implements OwnSecretsStore {
    final OwnSecretsStore.InMemory inner = new OwnSecretsStore.InMemory();
    final java.util.Set<Owner> owners = java.util.concurrent.ConcurrentHashMap.newKeySet();

    @Override
    public Map<String, String> values(Owner owner) {
      return inner.values(owner);
    }

    @Override
    public void put(Owner owner, String name, String value) {
      inner.put(owner, name, value);
      owners.add(owner);
    }

    @Override
    public boolean delete(Owner owner, String name) {
      return inner.delete(owner, name);
    }
  }

  @Test
  void aKeyTheOperatorDeletedIsNoKeyYetAgain() throws Exception {
    Store store = new Store();
    var nodes = new LinkedHashMap<String, Map.Entry<String, Map<String, Object>>>();
    nodes.put("a", Map.entry("ssh-command", Map.of("service", "box", "command", "whoami")));
    try (TestFlow f =
        new TestFlow(new TestServices().service("box", generated()), data, b -> b.ownSecrets(store), nodes)) {
      assertThat(f.awaitAlarm("a", Duration.ofSeconds(10))).startsWith("No key yet: generate one.");
      f.engine.operate().perform("test", "a", "generate-key", null, true);
      String key = only(store).getValue().get(GeneratedKeys.NAME);
      server.authorize(publicLineOf(key));
      long end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
      while (f.alarm("a") != null && System.nanoTime() < end) Thread.sleep(20);
      f.send("{}");
      assertThat(f.next("a", "out", Duration.ofSeconds(20))).isNotNull();
      // the operator deletes it on the secrets page; the next SSH connection finds none
      store.delete(only(store).getKey(), GeneratedKeys.NAME);
      server.dropAll();
      end = System.nanoTime() + Duration.ofSeconds(10).toNanos();
      String a;
      while (((a = f.alarm("a")) == null || !a.startsWith("No key yet")) && System.nanoTime() < end) Thread.sleep(20);
      assertThat(a).startsWith("No key yet: generate one.");
    }
  }

  @Test
  void aNamespaceServicesOldKeyFileIsMovedIntoTheSecretsStoreAtFirstUse() throws Exception {
    Store store = new Store();
    String key = TestKeys.text("ed25519");
    server.authorize(TestKeys.publicLine("ed25519"));
    var nodes = new LinkedHashMap<String, Map.Entry<String, Map<String, Object>>>();
    // a node on another service first, only to make the namespace's plugin data folder
    nodes.put("probe", Map.entry("ssh-command", Map.of("service", "box", "command", "whoami")));
    TestServices services = new TestServices().service("box", generated()).service("local", generated());
    try (TestFlow f = new TestFlow(services, data, b -> b.ownSecrets(store), nodes)) {
      String ns = f.engine.configure().draft().configuration().namespaces().getFirst().id();
      f.awaitAlarm("probe", Duration.ofSeconds(10));
      Path old = GeneratedKeys.oldFile(folderOf(ns), "local");
      Files.createDirectories(old.getParent());
      Files.writeString(old, key);
      // the namespace's own service of that name (it wins over the server's), then its node
      var settings = (tools.jackson.databind.node.ObjectNode) TestFlow.JSON.valueToTree(generated());
      settings.remove(List.of("privateKey", "passphrase", "password"));
      f.engine.configure().putService(ns, "local", "ssh", settings);
      f.addNode("a", "ssh-command", Map.of("service", "local", "command", "whoami"));
      f.send("{}");
      Message out = f.next("a", "out", Duration.ofSeconds(20));
      assertThat(out).as("signed in with the moved key; alarm: %s", f.alarm("a")).isNotNull();
      assertThat(old).doesNotExist();
      var space = only(store);
      assertThat(space.getKey().key()).isEqualTo(OwnSecretsStore.Owner.service(ns, "local"));
      assertThat(space.getValue().get(GeneratedKeys.NAME)).isEqualTo(key);
    }
  }

  @Test
  void aServerServicesOldKeyFileIsUsedUntilAWholeServerActionMovesIt() throws Exception {
    String key = TestKeys.text("ed25519");
    server.authorize(TestKeys.publicLine("ed25519"));
    Path folder;
    try (NodeHarness first = command()) {
      first.awaitAlarm(); // no key yet: the node has made its plugin data folder
      folder = folderOf(first.engine().configure().draft().configuration().namespaces().getFirst().id());
    }
    Path old = GeneratedKeys.oldFile(folder, "box");
    Files.createDirectories(old.getParent());
    Files.writeString(old, key);
    try (NodeHarness h = command()) {
      h.send("{}");
      assertThat(h.next("out").payload().path("stdout").asString()).isEqualTo("alice\n");
      // a server service's space is written only by a whole-server action: the file stays, said once
      assertThat(old).exists();
      Logs.await(h, "is still in the plugin's data folder");
      h.action("show-public-key");
      Logs.await(h, "The public key of service 'box'");
      assertThat(old).doesNotExist();
      assertThat(h.ownSecrets("box").get(GeneratedKeys.NAME)).isEqualTo(key);
    }
  }

  @Test
  void loadMovesTheOldFileAndANoteSaysWhyWhenItCannot() throws Exception {
    Path folder = TestServer.tempFolder("pd");
    Path old = GeneratedKeys.oldFile(folder, "svc");
    Files.createDirectories(old.getParent());
    Files.writeString(old, "KEYTEXT");
    Map<String, String> kept = new TreeMap<>();
    boolean[] refuse = {true};
    OwnSecrets space =
        new OwnSecrets() {
          public Optional<String> get(String n) {
            return Optional.ofNullable(kept.get(n));
          }

          public void put(String n, String v) throws NodeError {
            if (refuse[0]) throw new NodeError("Service 'svc' is shared by the whole server.");
            kept.put(n, v);
          }

          public boolean delete(String n) {
            return kept.remove(n) != null;
          }

          public List<String> names() {
            return new ArrayList<>(kept.keySet());
          }
        };
    var f = GeneratedKeys.load(space, folder, "svc");
    assertThat(f.text()).isEqualTo("KEYTEXT");
    assertThat(f.note()).contains("still in the plugin's data folder").contains("whole server");
    assertThat(old).exists();
    refuse[0] = false;
    f = GeneratedKeys.load(space, folder, "svc");
    assertThat(f.note()).isNull();
    assertThat(old).doesNotExist();
    assertThat(kept).containsEntry(GeneratedKeys.NAME, "KEYTEXT");
    assertThat(GeneratedKeys.load(space, folder, "svc").text()).isEqualTo("KEYTEXT");
    // a move cut short after the put, in this namespace: the file holds the kept key itself, so it
    // is deleted quietly (removing its authorized_keys line would lock the service out)
    Files.writeString(old, "KEYTEXT");
    f = GeneratedKeys.load(space, folder, "svc");
    assertThat(f.text()).isEqualTo("KEYTEXT");
    assertThat(f.note()).isNull();
    assertThat(old).doesNotExist();
    // another namespace's 0.1 file beside the kept key: deleted, and said
    Path other = TestServer.tempFolder("pd2");
    Path otherOld = GeneratedKeys.oldFile(other, "svc");
    Files.createDirectories(otherOld.getParent());
    Files.writeString(otherOld, "OTHERKEY");
    f = GeneratedKeys.load(space, other, "svc");
    assertThat(f.text()).isEqualTo("KEYTEXT");
    assertThat(f.note()).contains("Deleted the key file version 0.1").contains("modcron-svc");
    assertThat(otherOld).doesNotExist();
    assertThat(GeneratedKeys.load(space, other, "svc").note()).isNull(); // said once: the file is gone
    kept.clear();
    assertThat(GeneratedKeys.load(space, folder, "svc")).isNull(); // none kept, no file left
  }

  // helpers

  /** The one space the store keeps values in. */
  static Map.Entry<OwnSecretsStore.Owner, Map<String, String>> only(Store store) {
    var spaces =
        store.owners.stream()
            .map(o -> Map.entry(o, store.values(o)))
            .filter(e -> !e.getValue().isEmpty())
            .toList();
    assertThat(spaces).hasSize(1);
    return spaces.getFirst();
  }

  static String publicLineOf(String keyText) throws Exception {
    return GeneratedKeys.publicLine(GeneratedKeys.parse(keyText, "box"), "box");
  }

  /** The plugin's data folder of a namespace, once a node of the plugin has made it. */
  Path folderOf(String ns) throws Exception {
    try (Stream<Path> all = Files.walk(data)) {
      return all.filter(Files::isDirectory)
          .filter(p -> p.getFileName().toString().equals(ns))
          .findFirst()
          .orElseThrow(() -> new AssertionError("no plugin data folder for " + ns));
    }
  }
}
