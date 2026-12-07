// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import java.io.IOException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.config.hosts.HostConfigEntryResolver;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.keyprovider.KeyIdentityProvider;

/** An SSH client for the listening nodes' tests: MINA's own, on loopback, with a test key. */
final class TestClient implements AutoCloseable {
  final SshClient client;
  final AtomicReference<PublicKey> hostKey = new AtomicReference<>();

  TestClient() {
    JdkEd25519.register();
    client = SshClient.setUpDefaultClient();
    client.setHostConfigEntryResolver(HostConfigEntryResolver.EMPTY);
    client.setKeyIdentityProvider(KeyIdentityProvider.EMPTY_KEYS_PROVIDER);
    client.setServerKeyVerifier(
        (s, a, k) -> {
          hostKey.set(k);
          return true;
        });
    client.start();
  }

  /** A session signed in as this user with this key (null: none) and password (null: none). */
  ClientSession signIn(int port, String user, KeyPair key, String password) throws IOException {
    ClientSession s = client.connect(user, "127.0.0.1", port).verify(Duration.ofSeconds(10)).getSession();
    if (key != null) s.addPublicKeyIdentity(key);
    if (password != null) s.addPasswordIdentity(password);
    s.auth().verify(Duration.ofSeconds(10));
    return s;
  }

  @Override
  public void close() {
    client.stop();
  }

  /** A TCP port free on loopback now, for a node's own port. */
  static int freePort() {
    return com.modcron.testing.NodeHarness.Builder.freePortFor("tcp");
  }
}
