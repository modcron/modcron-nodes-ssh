// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.DraftView;
import com.modcron.node.Problem;
import java.util.List;

/**
 * The draft check for the nodes that hold what a client sends in working memory: a warning, never
 * an error (the server's memory can change), when the largest upload or input is more than the
 * working memory this server gives a node at once. 0 from the draft means not known: no warning.
 */
final class Capacity {
  private Capacity() {}

  static void check(
      List<Problem> problems, DraftView draft, String field, String label, long limitBytes) {
    if (draft == null) return;
    long memory = draft.workingMemory();
    if (memory <= 0 || limitBytes <= memory) return;
    problems.add(
        Problem.warning(
            field,
            label
                + " of "
                + mib(limitBytes)
                + " is more than the "
                + mib(memory)
                + " of working memory this server gives a node while others hold memory: a larger"
                + " one is held only when nothing else is using it, or refused in words."));
  }

  private static String mib(long bytes) {
    double m = bytes / 1048576.0;
    return m == Math.rint(m) ? (long) m + " MiB" : String.format(java.util.Locale.ROOT, "%.1f MiB", m);
  }
}
