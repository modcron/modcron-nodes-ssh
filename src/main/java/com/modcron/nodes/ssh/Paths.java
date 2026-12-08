// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.Path;
import com.modcron.node.Problem;
import java.util.List;


/** Path and template checks for validate. */
final class Paths {
  private Paths() {}

  /** Adds an error for the field if the text is not a valid path. */
  static void checkPath(String field, String text, List<Problem> problems) {
    if (text == null || text.isBlank()) {
      problems.add(Problem.error(field, "A path is required."));
      return;
    }
    try {
      Path.parse(text);
    } catch (IllegalArgumentException e) {
      problems.add(Problem.error(field, e.getMessage()));
    }
  }

  /** Adds an error for the field if the text holds an invalid {{path}}. */
  static void checkTemplate(String field, String template, List<Problem> problems) {
    for (String p : Path.templatePaths(template)) {
      try {
        Path.parse(p);
      } catch (IllegalArgumentException e) {
        problems.add(Problem.error(field, "Invalid path in {{" + p + "}}: " + e.getMessage()));
      }
    }
  }
}
