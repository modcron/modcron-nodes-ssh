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
 * SSH In in Interactive mode on the smallest server: a JVM of its own with a heap of 128 MB and the
 * options the image runs at that heap (its collector, exiting if it runs out of memory), which the
 * main checks first ({@link ServerJvm#requireImageCollector()}). Two nodes, each with Most sessions
 * (4) open at once, each session sending lines at the 64 KB limit: each session is answered or
 * refused in words; the JVM never exits for want of memory.
 */
class SmallHeapInteractiveTest {
  static final long HEAP = 128L << 20;

  @Test
  void twoNodesWithFourSessionsEachSendingLinesAtTheLimitAt128Mb() throws Exception {
    List<String> cmd = new ArrayList<>();
    cmd.add(Path.of(System.getProperty("java.home"), "bin", "java").toString());
    cmd.add("-Xmx" + (HEAP >> 20) + "m");
    cmd.addAll(ServerJvm.collectorFor(HEAP));
    cmd.addAll(List.of("-cp", System.getProperty("java.class.path"), SmallHeapInteractiveMain.class.getName()));
    cmd.add(String.valueOf(HEAP >> 20));
    Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    assertThat(p.waitFor(240, TimeUnit.SECONDS)).as("finished").isTrue();
    assertThat(p.exitValue()).as("eight sessions at 128 MB: exit code; output:\n" + out).isZero();
    int sessions = 2 * SmallHeapInteractiveMain.SESSIONS_PER_NODE;
    assertThat(out).as(out).contains("sessions: " + sessions).contains("waiting after: 0");
    List<String> lines =
        out.lines().filter(l -> l.equals("answered") || l.startsWith("refused: ")).toList();
    System.out.println("SMALLHEAP interactive: " + lines);
    if (!lines.stream().allMatch(l -> l.equals("answered"))) System.out.println(out);
    assertThat(lines).as(out).hasSize(sessions).contains("answered");
    assertThat(lines)
        .allSatisfy(
            l -> assertThat(l).satisfiesAnyOf(
                x -> assertThat(x).isEqualTo("answered"),
                x -> assertThat(x).startsWith("refused: ").contains("busy")));
  }
}
