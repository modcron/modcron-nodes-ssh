// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.testing.ServerJvm;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/**
 * SSH In answered by its reply connector on the smallest server: a JVM of its own with a heap of
 * 128 MB and the options the image runs at that heap (its collector, exiting if it runs out of
 * memory), which the main checks first ({@link ServerJvm#requireImageCollector()}). Two commands at
 * once, each with 1 MiB of input answered with 1 MiB of output, are each answered or refused in
 * words; the JVM never exits for want of memory.
 */
class SmallHeapReplyTest {
  static final long HEAP = 128L << 20;

  @Test
  void twoCommandsAtOnceWithOneMibInAndOutAnsweredByTheReplyConnectorAt128Mb() throws Exception {
    List<String> cmd = new ArrayList<>();
    cmd.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
    cmd.add("-Xmx" + (HEAP >> 20) + "m");
    cmd.addAll(ServerJvm.collectorFor(HEAP));
    cmd.addAll(List.of("-cp", System.getProperty("java.class.path"), SmallHeapReplyMain.class.getName()));
    cmd.add(String.valueOf(HEAP >> 20));
    Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    assertThat(p.waitFor(240, TimeUnit.SECONDS)).as("finished").isTrue();
    assertThat(p.exitValue()).as("two at once at 128 MB: exit code; output:\n" + out).isZero();
    assertThat(out).as(out).contains("answers: 2").contains("waiting after: 0");
    List<String> lines =
        out.lines().filter(l -> l.equals("answered") || l.startsWith("refused: ")).toList();
    System.out.println("SMALLHEAP reply: " + lines);
    assertThat(lines).as(out).hasSize(2).contains("answered");
    assertThat(lines)
        .allSatisfy(
            l -> assertThat(l).satisfiesAnyOf(
                x -> assertThat(x).isEqualTo("answered"),
                x -> assertThat(x).startsWith("refused: 75 busy, try again")));
  }
}
