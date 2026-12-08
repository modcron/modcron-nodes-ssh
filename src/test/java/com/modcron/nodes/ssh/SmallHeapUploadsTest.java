// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * SFTP In at the smallest heap a server is supported with (128 MB), in a JVM of its own that ends
 * at once if it runs out of memory, with OpenSSH's sftp uploading several files at once: at the
 * defaults, and at settings far past what the server can hold (Largest file 64 MiB, 8 sessions,
 * four 40 MiB files). Each upload is taken whole or refused in words; the server never exits.
 */
class SmallHeapUploadsTest {
  static List<String> run(int largestMib, int sessions, int uploads, int fileMib) throws Exception {
    Assumptions.assumeTrue(OpenSshClientsTest.has("sftp"), "no sftp program here");
    String java = System.getProperty("java.home") + File.separator + "bin" + File.separator + "java";
    Process p =
        new ProcessBuilder(
                List.of(
                    java,
                    "-Xmx128m",
                    "-XX:+ExitOnOutOfMemoryError",
                    "-cp",
                    System.getProperty("java.class.path"),
                    SmallHeapUploadsMain.class.getName(),
                    "128",
                    String.valueOf(largestMib),
                    String.valueOf(sessions),
                    String.valueOf(uploads),
                    String.valueOf(fileMib)))
            .redirectErrorStream(true)
            .start();
    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    assertThat(p.waitFor(300, TimeUnit.SECONDS)).as("finished").isTrue();
    assertThat(p.exitValue()).as("exit code at 128 MB; output:\n" + out).isZero();
    assertThat(out).as(out).contains("uploads: " + uploads);
    List<String> results = out.lines().filter(l -> l.equals("read") || l.equals("refused")).toList();
    System.out.println("SMALLHEAP uploads " + fileMib + " MiB x" + uploads + " at " + largestMib + " MiB/" + sessions + ": " + results);
    out.lines().filter(l -> l.startsWith("log: ")).forEach(l -> System.out.println("SMALLHEAP " + l));
    assertThat(results).as(out).hasSize(uploads);
    assertThat(out).doesNotContain("short: ");
    if (results.contains("refused")) {
      // a refusal is said in the node log, in words (the sftp program shows only "Failure")
      assertThat(out).contains("log: Refused");
      assertThat(out.lines().filter(l -> l.startsWith("log: Refused the upload")))
          .allSatisfy(l -> assertThat(l).containsAnyOf("busy, try again", "too large for this server"));
    }
    return results;
  }

  @Test
  void limitTestFourFortyMibUploadsAtOnceAtLargestFile64MibAnd8SessionsAt128MbAreResultsOrRefusals()
      throws Exception {
    run(64, 8, 4, 40);
  }

  @Test
  void fourFifteenMibUploadsAtOnceAtTheDefaultsAt128MbAreResultsOrRefusals() throws Exception {
    List<String> r = run(16, 4, 4, 15);
    assertThat(r).contains("read");
  }
}
