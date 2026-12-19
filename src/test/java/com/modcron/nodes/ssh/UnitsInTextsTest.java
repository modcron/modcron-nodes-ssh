// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.engine.Engine;
import com.modcron.engine.FieldInfo;
import com.modcron.engine.NodeTypeInfo;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Sizes in the texts a person reads are said in MB and KB, never MiB or KiB. */
class UnitsInTextsTest {

  @Test
  void sizesAreSaidInMbAndKbNeverMibOrKib() {
    Engine engine = Engine.builder().build();
    engine.start();
    try {
      List<NodeTypeInfo> types = engine.monitor().nodeTypes();
      assertThat(types).isNotEmpty();
      for (NodeTypeInfo t : types) {
        assertThat(String.valueOf(t.description())).as(t.id()).doesNotContainPattern("[KMG]iB");
        units(t.id(), t.fields());
      }
    } finally {
      engine.shutdown(java.time.Duration.ZERO);
    }
  }

  private static void units(String where, List<FieldInfo> fields) {
    if (fields == null) {
      return;
    }
    for (FieldInfo f : fields) {
      assertThat(f.label() + " / " + f.help()).as(where + "." + f.name()).doesNotContainPattern("[KMG]iB");
      units(where + "." + f.name(), f.fields());
    }
  }
}
