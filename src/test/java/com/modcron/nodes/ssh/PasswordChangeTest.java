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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** A password changed while the node runs counts from the next sign-in, with no reset. */
class PasswordChangeTest {
  final Map<String, String> secrets = new ConcurrentHashMap<>();
  final TestClient client = new TestClient();
  Duration backoff;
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

  @ParameterizedTest
  @ValueSource(strings = {"sftp-in", "ssh-in"})
  void theChangedPasswordCountsAtTheNextSignIn(String type) throws Exception {
    int port = TestClient.freePort();
    secrets.put("cam-pw", "old-secret-1");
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
    awaitLine("SSH host key");

    try (ClientSession open = signIn(port, "old-secret-1")) {
      secrets.put("cam-pw", "new-secret-2");
      engine.configure().deploy("test"); // nothing in the flow changed: the node is not restarted

      assertRefused(port, "old-secret-1");
      signIn(port, "new-secret-2").close();
      assertThat(open.isOpen()).as("a session already signed in").isTrue();
    }

    secrets.put("cam-pw", "");
    assertRefused(port, "new-secret-2");
    secrets.remove("cam-pw");
    assertRefused(port, "new-secret-2");
    awaitLine("Secret 'cam-pw' is not set");

    secrets.put("cam-pw", "new-secret-2");
    signIn(port, "new-secret-2").close();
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

  /** The node log is written after the listener starts and after a refusal: wait for the line. */
  private void awaitLine(String part) {
    long end = System.nanoTime() + Duration.ofSeconds(30).toNanos();
    while (logs.lines(LogQuery.all(1000)).stream().noneMatch(l -> l.text().contains(part))) {
      assertThat(System.nanoTime()).as("a log line with: %s", part).isLessThan(end);
      TestFlow.sleep(20);
    }
  }
}
