// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.testing.NodeHarness;

/** Waiting for a node log line (the log is written as the node runs, on its threads). */
final class Logs {
  private Logs() {}

  static String await(NodeHarness h, String part) throws InterruptedException {
    long end = System.nanoTime() + 10_000_000_000L;
    while (System.nanoTime() < end) {
      String all = String.join("\n", h.log());
      if (all.contains(part)) return all;
      Thread.sleep(20);
    }
    String all = String.join("\n", h.log());
    assertThat(all).contains(part);
    return all;
  }
}
