// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;

/** Reading an Expected host key, the remembered keys file, and private key texts. */
class HostKeysTest {
  @Test
  void anExpectedHostKeyIsAFingerprintOrAKnownHostsLine() throws Exception {
    KeyPair k = TestServer.newHostKey();
    String fp = HostKeys.fingerprint(k.getPublic());
    assertThat(fp).startsWith("SHA256:").hasSize(7 + 43);
    assertThat(HostKeys.parseExpected(fp).matches(k.getPublic())).isTrue();
    assertThat(HostKeys.parseExpected(" " + fp + "= ").matches(k.getPublic())).isTrue();
    String line = HostKeys.line(k.getPublic());
    assertThat(HostKeys.parseExpected(line).matches(k.getPublic())).isTrue();
    assertThat(HostKeys.parseExpected("files.example.com,10.0.0.5 " + line).matches(k.getPublic())).isTrue();
    assertThat(HostKeys.parseExpected("|1|c2FsdA==|aGFzaA== " + line + " comment").matches(k.getPublic()))
        .isTrue();
    assertThat(HostKeys.parseExpected(fp).matches(TestServer.newHostKey().getPublic())).isFalse();
  }

  @Test
  void anExpectedHostKeyThatIsNeitherIsRefusedInWords() {
    assertThatThrownBy(() -> HostKeys.parseExpected("SHA256:short"))
        .hasMessageContaining("not a SHA-256 fingerprint");
    assertThatThrownBy(() -> HostKeys.parseExpected("MD5:aa:bb"))
        .hasMessageContaining("MD5 fingerprint");
    assertThatThrownBy(() -> HostKeys.parseExpected("@cert-authority *.example.com ssh-ed25519 AAAA"))
        .hasMessageContaining("marker");
    assertThatThrownBy(() -> HostKeys.parseExpected("host ssh-ed25519 notbase64!"))
        .hasMessageContaining("could not be read");
    assertThatThrownBy(() -> HostKeys.parseExpected("hello"))
        .hasMessageContaining("neither a SHA256: fingerprint nor a known_hosts line");
  }

  @Test
  void theStoreRemembersOncePerServerAndForgets() throws Exception {
    Path folder = Files.createTempDirectory("store");
    HostKeys.Store store = HostKeys.Store.in(folder);
    String a = HostKeys.line(TestServer.newHostKey().getPublic());
    String b = HostKeys.line(TestServer.newHostKey().getPublic());
    String id = HostKeys.serverId("Files.Example.com", 2222);
    assertThat(id).isEqualTo("files.example.com:2222");
    assertThat(HostKeys.serverId("::1", 22)).isEqualTo("[::1]:22");
    assertThat(store.rememberIfAbsent(id, a)).isEqualTo(a);
    assertThat(store.rememberIfAbsent(id, b)).isEqualTo(a); // the first stays
    assertThat(HostKeys.Store.in(folder).get(id)).isEqualTo(a);
    assertThat(Files.readString(folder.resolve(HostKeys.FILE))).contains(id + " " + a);
    assertThat(store.forget(id)).isTrue();
    assertThat(store.forget(id)).isFalse();
    assertThat(store.get(id)).isNull();
    assertThat(folder.resolve(HostKeys.FILE + ".new")).doesNotExist();
  }

  @Test
  void aKeyPastedOnOneLineIsPutBackInShape() {
    String key = TestServer.key("ed25519");
    String oneLine = key.replace('\n', ' ');
    assertThat(PrivateKeys.normalise(oneLine)).isEqualTo(PrivateKeys.normalise(key));
    String pem = TestServer.key("rsa-pem");
    assertThat(PrivateKeys.normalise(pem.replace("\n", "  "))).isEqualTo(PrivateKeys.normalise(pem));
  }

  @Test
  void keyTextsThatAreNotPrivateKeysAreSaidInWords() {
    assertThatThrownBy(() -> PrivateKeys.load(TestServer.key("ed25519.pub"), null))
        .hasMessageContaining("not the text of a key file");
    assertThatThrownBy(() -> PrivateKeys.load("PuTTY-User-Key-File-3: ssh-ed25519\nfoo", null))
        .hasMessageContaining("PuTTY");
    assertThatThrownBy(() -> PrivateKeys.load("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----", null))
        .hasMessageContaining("holds a public key");
  }
}
