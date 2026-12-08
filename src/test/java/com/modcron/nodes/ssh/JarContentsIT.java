// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.jar.JarFile;
import org.junit.jupiter.api.Test;

/**
 * The plugin jar as built (after package, so on {@code mvn verify}): it carries this plugin's own
 * LICENSE and NOTICE and the bundled libraries' licence texts, its descriptor and the Node API
 * version, and holds the libraries only under their relocated packages.
 */
class JarContentsIT {
  @Test
  void theJarCarriesItsLicencesDescriptorAndOnlyRelocatedLibraries() throws Exception {
    Path jar = Path.of(System.getProperty("plugin.jar"));
    assertThat(jar).exists();
    try (JarFile j = new JarFile(jar.toFile())) {
      List<String> names = j.stream().map(e -> e.getName()).toList();
      assertThat(names).contains("META-INF/LICENSE", "META-INF/NOTICE");
      for (Path l : Files.list(Path.of("LICENSES")).toList()) {
        assertThat(names).contains("META-INF/LICENSES/" + l.getFileName());
      }
      // this plugin's own texts, not a library's
      String notice = new String(j.getInputStream(j.getEntry("META-INF/NOTICE")).readAllBytes(), StandardCharsets.UTF_8);
      assertThat(notice).isEqualTo(Files.readString(Path.of("NOTICE")));
      String licence = new String(j.getInputStream(j.getEntry("META-INF/LICENSE")).readAllBytes(), StandardCharsets.UTF_8);
      assertThat(licence).isEqualTo(Files.readString(Path.of("LICENSE")));
      var m = j.getManifest().getMainAttributes();
      assertThat(m.getValue("Modcron-Plugin-Id")).isEqualTo("modcron-nodes-ssh");
      assertThat(m.getValue("Modcron-Plugin-Repository")).isEqualTo("modcron/modcron-nodes-ssh");
      assertThat(names).contains("META-INF/modcron/node-types", "META-INF/modcron/node-api-version");
      assertThat(names)
          .filteredOn(n -> n.endsWith(".class"))
          .allMatch(n -> n.startsWith("com/modcron/nodes/ssh/") || n.startsWith("com/modcron/ssh/shaded/"));
      assertThat(names).noneMatch(n -> n.endsWith("module-info.class"));
      assertThat(names).doesNotContain("META-INF/services/java.nio.file.spi.FileSystemProvider");
    }
  }
}
