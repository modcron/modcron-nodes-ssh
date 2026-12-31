// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.modcron.engine.Engine;
import com.modcron.engine.LogQuery;
import com.modcron.engine.configuration.Flow;
import com.modcron.engine.spi.InMemoryLogRepository;
import com.modcron.engine.spi.SecretResolver;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.sshd.client.session.ClientSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** A password changed while the node runs counts from the next sign-in, with no reset. */
class PasswordChangeTest {
  final Map<String, String> secrets = new ConcurrentHashMap<>();
  final TestClient client = new TestClient();
  Duration backoff;
  volatile boolean unreadable;
  Engine engine;
  final InMemoryLogRepository logs = new InMemoryLogRepository(100, 100, 10_000, 100);

  @BeforeEach
  void noBackOff() {
    backoff = SshListener.backoffFirst;
    SshListener.backoffFirst = Duration.ofNanos(1);
  }

  @AfterEach
  void down() {
    SshListener.backoffFirst = backoff;
    client.close();
    if (engine != null) engine.shutdown(Duration.ofSeconds(5));
  }

  static final String NOT_SET = "Secret 'cam-pw' is not set: every password sign-in is refused until it is set.";
  static final String UNREADABLE = "Secret 'cam-pw' could not be read: every password sign-in is refused until it can be read.";

  @ParameterizedTest
  @ValueSource(strings = {"sftp-in", "ssh-in"})
  void theChangedPasswordCountsAtTheNextSignIn(String type) throws Exception {
    int port = TestClient.freePort();
    secrets.put("cam-pw", "old-secret-1");
    deploy(type, port);
    awaitLines("SSH host key", 1);

    try (ClientSession open = signIn(port, "old-secret-1")) {
      secrets.put("cam-pw", "new-secret-2");
      engine.configure().deploy("test"); // nothing in the flow changed: the node is not restarted

      assertRefused(port, "old-secret-1");
      signIn(port, "new-secret-2").close();
      assertThat(open.isOpen()).as("a session already signed in").isTrue();
    }

    secrets.put("cam-pw", "");
    assertRefused(port, "new-secret-2");
    awaitLines(NOT_SET, 1);
    secrets.remove("cam-pw");
    assertRefused(port, "new-secret-2");
    secrets.put("cam-pw", "new-secret-2");
    signIn(port, "new-secret-2").close();

    secrets.remove("cam-pw");
    assertRefused(port, "new-secret-2");
    awaitLines(NOT_SET, 2); // said again: it had been read in between
    secrets.put("cam-pw", "new-secret-2");
    signIn(port, "new-secret-2").close();

    unreadable = true;
    assertRefused(port, "new-secret-2");
    assertRefused(port, "new-secret-2");
    unreadable = false;
    signIn(port, "new-secret-2").close();
    unreadable = true;
    assertRefused(port, "new-secret-2");
    awaitLines(UNREADABLE, 2);
    // the log keeps its order, so a line too many would be here by now
    assertThat(lines(NOT_SET)).isEqualTo(2);
  }

  private void deploy(String type, int port) throws Exception {
    engine =
        Engine.builder()
            .classPathNodeTypes(false)
            .nodeTypes(SftpIn.class, SshIn.class)
            .ownSecrets(new com.modcron.engine.spi.OwnSecretsStore.InMemory())
            .socketsAnyPort(true, "127.0.0.1", Map.of())
            .secrets(
                new SecretResolver() {
                  @Override
                  public String resolve(String namespaceId, String name) {
                    if (unreadable) throw new IllegalStateException("the secrets file is damaged");
                    return secrets.get(name);
                  }

                  @Override
                  public java.util.Collection<String> knownValues() {
                    return secrets.values();
                  }
                })
            .logRepository(logs)
            .build();
    engine.start();
    String ns = engine.configure().draft().configuration().namespaces().getFirst().id();
    var node =
        TestFlow.node(
            "in",
            type,
            Map.of("socket", port + "/tcp", "alsoPassword", true, "user", "camera", "password", "cam-pw"));
    engine.configure().putFlow(new Flow("f", ns, "f", "", List.of(node), List.of(), List.of()));
    engine.configure().deploy("test");
  }

  @ParameterizedTest
  @ValueSource(strings = {"sftp-in", "ssh-in"})
  void theNodeDoesNotStartWithoutThePassword(String type) throws Exception {
    deploy(type, TestClient.freePort());
    // the refusal reaches the log in more than one line, so wait for the first only
    awaitLine("Also allow a password is on, but secret 'cam-pw' is not set.");
    assertThat(lines("SSH host key")).as("a listening node").isZero();
  }

  @Test
  void thePasswordHelpSaysWhenAChangeCounts() {
    assertThat(Listening.PASSWORD_HELP)
        .contains("Read at each sign-in, so a change counts at once")
        .contains("Connections that are already open stay open (reset the node to close them)");
  }

  ClientSession signIn(int port, String password) throws java.io.IOException {
    return client.signIn(port, "camera", null, password);
  }

  /**
   * The server answered and would not sign in. The session is closed: left open, it would take one
   * of the node's places, and a later try would be turned away before any password was read.
   */
  private void assertRefused(int port, String password) throws java.io.IOException {
    try (ClientSession s =
        client.client.connect("camera", "127.0.0.1", port).verify(Duration.ofSeconds(10)).getSession()) {
      s.addPasswordIdentity(password);
      assertThatThrownBy(() -> s.auth().verify(Duration.ofSeconds(10)))
          .hasMessageContaining("No more authentication methods available");
    }
  }

  private long lines(String part) {
    return logs.lines(LogQuery.all(1000)).stream().filter(l -> l.text().contains(part)).count();
  }

  private void awaitLine(String part) {
    awaitAtLeast(part, 1);
  }

  private void awaitAtLeast(String part, int count) {
    long end = System.nanoTime() + Duration.ofSeconds(30).toNanos();
    while (lines(part) < count) {
      assertThat(System.nanoTime()).as("%s log lines with: %s", count, part).isLessThan(end);
      TestFlow.sleep(20);
    }
  }

  /** The node log is written after the listener starts and after a refusal: wait for the lines. */
  private void awaitLines(String part, int count) {
    awaitAtLeast(part, count);
    assertThat(lines(part)).as("log lines with: %s", part).isEqualTo(count);
  }
}
