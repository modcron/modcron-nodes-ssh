// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Tests that need an OpenSSH program on the PATH (ssh, sftp) skip without it, saying so; with the
 * environment variable {@code MODCRON_TEST_REQUIRE_SERVERS=1} they fail instead, naming the program
 * (a nightly that must not pass without them).
 */
final class RequiredTools {
  private RequiredTools() {}

  /** The failure's words when the program is required and missing; else null. */
  static String missing(String program, boolean present, String requireServers) {
    if (present || !"1".equals(requireServers)) return null;
    return program + " is not on the PATH (MODCRON_TEST_REQUIRE_SERVERS=1)";
  }

  /** Skips the running test, saying why, when the program is not there; fails instead when it is required. */
  static void need(String program, String skipped) {
    boolean present = OpenSshClientsTest.has(program);
    String m = missing(program, present, System.getenv("MODCRON_TEST_REQUIRE_SERVERS"));
    if (m != null) throw new AssertionError(m);
    assumeTrue(present, skipped);
  }

  /** For a part of a test that runs only where the program is: fails when it is required and missing, else does nothing. */
  static void failIfRequired(String program) {
    String m = missing(program, OpenSshClientsTest.has(program), System.getenv("MODCRON_TEST_REQUIRE_SERVERS"));
    if (m != null) throw new AssertionError(m);
  }
}
