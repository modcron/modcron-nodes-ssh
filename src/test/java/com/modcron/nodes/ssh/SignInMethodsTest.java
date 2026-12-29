// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.modcron.testing.NodeHarness;
import java.lang.reflect.Field;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.client.session.ClientUserAuthService;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * The sign-in methods SSH In and SFTP In offer a client. A method the library has and no setting
 * switches on (GSSAPI, keyboard-interactive, host-based) must never be on the list; public key is
 * on it even with no allowed key, and every key is then refused.
 */
class SignInMethodsTest {
  @ParameterizedTest(name = "{0}, allowed key: {1}, password: {2}")
  @CsvSource({
    "ssh-in,  true,  false, publickey",
    "ssh-in,  true,  true,  'publickey,password'",
    "ssh-in,  false, true,  'publickey,password'",
    "sftp-in, true,  false, publickey",
    "sftp-in, true,  true,  'publickey,password'",
    "sftp-in, false, true,  'publickey,password'",
  })
  void offersOnlyWhatTheSettingsSwitchOn(String type, boolean key, boolean password, String offered) throws Exception {
    int port = TestClient.freePort();
    Map<String, Object> config = new HashMap<>(Map.of("socket", port + "/tcp"));
    if (key) config.put("allowedKeys", TestKeys.publicLine("ed25519"));
    if (password) config.putAll(Map.of("alsoPassword", true, "user", "camera", "password", "cam-pw"));
    var node = type.equals("ssh-in") ? NodeHarness.of(SshIn.class) : NodeHarness.of(SftpIn.class);
    try (NodeHarness h = node.socketsAnyPort().secret("cam-pw", "cam-secret-1").config(config).start();
        TestClient client = new TestClient()) {
      assertThat(offeredTo(client, port)).containsExactlyInAnyOrder(offered.split(","));
    }
  }

  /** The server's own list, from its answer to a client that has nothing to sign in with. */
  private static List<String> offeredTo(TestClient client, int port) throws Exception {
    try (ClientSession s = client.client.connect("camera", "127.0.0.1", port).verify(Duration.ofSeconds(10)).getSession()) {
      assertThatThrownBy(() -> s.auth().verify(Duration.ofSeconds(10))).isInstanceOf(Exception.class);
      Field methods = ClientUserAuthService.class.getDeclaredField("serverMethods");
      methods.setAccessible(true);
      List<?> said = (List<?>) methods.get(s.getService(ClientUserAuthService.class));
      return said.stream().map(Object::toString).toList();
    }
  }
}
