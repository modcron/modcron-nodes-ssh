// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class RequiredToolsTest {
  @Test
  void aMissingProgramFailsWhenRequiredNamingIt() {
    assertThat(RequiredTools.missing("sftp", false, "1")).isEqualTo("sftp is not on the PATH (MODCRON_TEST_REQUIRE_SERVERS=1)");
    assertThat(RequiredTools.missing("ssh", false, "1")).startsWith("ssh is not on the PATH");
  }

  @Test
  void otherwiseNothingFails() {
    assertThat(RequiredTools.missing("sftp", false, null)).isNull();
    assertThat(RequiredTools.missing("sftp", false, "0")).isNull();
    assertThat(RequiredTools.missing("sftp", true, "1")).isNull();
  }
}
