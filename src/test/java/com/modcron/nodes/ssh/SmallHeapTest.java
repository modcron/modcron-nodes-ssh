// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/**
 * The SSH nodes at the smallest heap a server is supported with (128 MB), in a JVM of its own that
 * ends at once if it runs out of memory: two nodes at once with their default settings, SSH
 * Command with 1 MiB of output each, and SFTP read of a 16 MiB file each. Each answer is a result
 * or a refusal in words; the JVM never exits for want of memory.
 */
class SmallHeapTest {
  static List<String> run(String kind) throws Exception {
    String java = System.getProperty("java.home") + File.separator + "bin" + File.separator + "java";
    Process p =
        new ProcessBuilder(
                List.of(
                    java,
                    "-Xmx128m",
                    "-XX:+ExitOnOutOfMemoryError",
                    "-cp",
                    System.getProperty("java.class.path"),
                    SmallHeapMain.class.getName(),
                    kind,
                    "128"))
            .redirectErrorStream(true)
            .start();
    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    assertThat(p.waitFor(240, TimeUnit.SECONDS)).as("finished").isTrue();
    assertThat(p.exitValue()).as(kind + ", two at once at 128 MB: exit code; output:\n" + out).isZero();
    assertThat(out).contains("answers: 2");
    List<String> lines =
        out.lines().filter(l -> l.equals("read") || l.startsWith("refused: ")).toList();
    assertThat(lines).as(out).hasSize(2);
    System.out.println("SMALLHEAP " + kind + ": " + lines);
    return lines;
  }

  @Test
  void twoSshCommandsWithOneMibOfOutputEachAt128MbBothRun() throws Exception {
    assertThat(run("command")).containsExactly("read", "read");
  }

  @Test
  void twoSftpReadsAtTheSixteenMibDefaultAt128MbReadOrRefuseInWords() throws Exception {
    List<String> lines = run("sftp-read");
    assertThat(lines).contains("read");
    for (String l : lines) {
      assertThat(l)
          .satisfiesAnyOf(
              x -> assertThat(x).isEqualTo("read"),
              x -> assertThat(x).startsWith("refused: ").contains("memory"));
    }
  }

  @Test
  void twoSftpInUploadsOfSixteenMibAndAnSshInBurstAt128MbAreResultsOrRefusalsInWords() throws Exception {
    String java = System.getProperty("java.home") + File.separator + "bin" + File.separator + "java";
    Process p =
        new ProcessBuilder(
                List.of(
                    java,
                    "-Xmx128m",
                    "-XX:+ExitOnOutOfMemoryError",
                    "-cp",
                    System.getProperty("java.class.path"),
                    SmallHeapServerMain.class.getName(),
                    "128"))
            .redirectErrorStream(true)
            .start();
    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    assertThat(p.waitFor(240, TimeUnit.SECONDS)).as("finished").isTrue();
    assertThat(p.exitValue()).as("two uploads and a burst at 128 MB: exit code; output:\n" + out).isZero();
    assertThat(out).contains("answers: " + (2 + SmallHeapServerMain.BURST));
    List<String> uploads = out.lines().filter(l -> l.equals("read") || l.startsWith("refused: ") && !l.contains("refused: 0")).toList();
    System.out.println("SMALLHEAP server: " + out.lines().filter(l -> l.equals("read") || l.equals("answered") || l.startsWith("refused: ")).toList());
    assertThat(out).contains("read"); // at least one upload is read whole
    assertThat(out.lines().filter(l -> l.startsWith("refused: ")))
        .allSatisfy(l -> assertThat(l).containsAnyOf("busy, try again", "memory", "at most"));
    assertThat(uploads).isNotEmpty();
  }
}
