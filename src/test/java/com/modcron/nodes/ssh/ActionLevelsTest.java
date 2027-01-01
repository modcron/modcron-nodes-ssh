// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.node.ActionLevel;
import com.modcron.node.ControlAction;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * An action that makes, replaces or forgets a key (a client key of the node, the host key it
 * serves, or the server key it trusts) is credential upkeep: it needs what changing a credential at
 * the server needs (a key that may configure the namespace; on a locked-down server a whole-server
 * level). Showing a public key stays at Operate.
 */
class ActionLevelsTest {

  static ActionLevel levelOf(Class<?> node, String action) {
    return Arrays.stream(node.getDeclaredMethods())
        .map(m -> m.getAnnotation(ControlAction.class))
        .filter(a -> a != null && a.value().equals(action))
        .findFirst()
        .orElseThrow(() -> new AssertionError(node.getSimpleName() + " has no action " + action))
        .level();
  }

  @Test
  void theClientsKeyActionsAndForgettingTheServersHostKeyAreCredentialUpkeep() {
    for (Class<?> node : List.of(SshCommand.class, Sftp.class)) {
      for (String action : List.of("generate-key", "replace-key", "forget-host-key")) {
        assertThat(levelOf(node, action))
            .as("%s %s", node.getSimpleName(), action)
            .isEqualTo(ActionLevel.CREDENTIAL_UPKEEP);
      }
    }
  }

  @Test
  void rotatingTheHostKeyAServerNodeServesNeedsConfigure() {
    for (Class<?> node : List.of(SshIn.class, SftpIn.class)) {
      assertThat(levelOf(node, "rotate-host-key"))
          .as("%s rotate-host-key", node.getSimpleName())
          .isEqualTo(ActionLevel.CREDENTIAL_UPKEEP);
    }
  }

  @Test
  void showingAPublicKeyStaysAtOperate() {
    for (Class<?> node : List.of(SshCommand.class, Sftp.class)) {
      assertThat(levelOf(node, "show-public-key")).as(node.getSimpleName()).isEqualTo(ActionLevel.OPERATE);
    }
  }

  @Test
  void closingSessionsIsOperate() {
    assertThat(levelOf(SshIn.class, "close-sessions")).isEqualTo(ActionLevel.OPERATE);
  }

  @Test
  void everyActionOfTheModuleIsListedHere() {
    // a new action must be given a level on purpose: add it to one of the lists above
    int declared = 0;
    for (Class<?> node : List.of(SshCommand.class, Sftp.class, SshIn.class, SftpIn.class)) {
      declared += (int) Arrays.stream(node.getDeclaredMethods()).filter(m -> m.isAnnotationPresent(ControlAction.class)).count();
    }
    assertThat(declared).isEqualTo(11); // 2 x (generate, replace, forget, show) + 2 x rotate + close sessions
  }
}
