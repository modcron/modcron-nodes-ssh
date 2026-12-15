// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.node.Message;
import com.modcron.testing.NodeHarness;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The OpenSSH sftp and ssh programs, where the machine has them, against SFTP In and SSH In on
 * loopback: what people will use. Skipped where they are missing.
 */
class OpenSshClientsTest {
  int port;
  Path dir;
  Path key;

  @BeforeEach
  void up() throws Exception {
    port = TestClient.freePort();
    dir = Files.createTempDirectory("openssh");
    key = dir.resolve("id");
    Files.writeString(key, TestKeys.text("ed25519"));
    Files.setPosixFilePermissions(key, PosixFilePermissions.fromString("rw-------"));
  }

  static boolean has(String program) {
    for (String d : System.getenv().getOrDefault("PATH", "").split(":")) {
      if (Files.isExecutable(Path.of(d, program))) return true;
    }
    return false;
  }

  List<String> common(String program, String portFlag) {
    List<String> c = new ArrayList<>(List.of(program, portFlag, String.valueOf(port), "-i", key.toString(),
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + dir.resolve("known"),
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-F", "/dev/null"));
    return c;
  }

  static String run(List<String> command, String stdin) throws Exception {
    Process p = new ProcessBuilder(command).redirectErrorStream(true).start();
    if (stdin != null) p.getOutputStream().write(stdin.getBytes(StandardCharsets.UTF_8));
    p.getOutputStream().close();
    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    assertThat(p.waitFor(30, TimeUnit.SECONDS)).isTrue();
    return "exit " + p.exitValue() + "\n" + out;
  }

  @Test
  void openSshSftpUploadsAFile() throws Exception {
    RequiredTools.need("sftp", "no sftp program here");
    Path file = dir.resolve("report.csv");
    Files.writeString(file, "a,b\n1,2\n");
    try (NodeHarness h =
        NodeHarness.of(SftpIn.class).socketsAnyPort()
            .config(Map.of("socket", port + "/tcp", "allowedKeys", TestKeys.publicLine("ed25519")))
            .start()) {
      Logs.await(h, "Listening for SFTP uploads");
      Path batch = dir.resolve("batch");
      Files.writeString(batch, "mkdir in\ncd in\nput " + file + "\nls\n");
      List<String> c = common("sftp", "-P");
      c.addAll(List.of("-b", batch.toString(), "scanner@127.0.0.1"));
      String out = run(c, null);
      assertThat(out).startsWith("exit 0");
      Message m = h.next("out");
      assertThat(m.payload().path("path").asString()).isEqualTo("/in/report.csv");
      assertThat(new String(m.attachments().get("report.csv").copyBytes(), StandardCharsets.UTF_8)).isEqualTo("a,b\n1,2\n");
      // SFTP In runs no command and no shell
      List<String> exec = common("ssh", "-p");
      exec.addAll(List.of("-n", "scanner@127.0.0.1", "ls"));
      assertThat(run(exec, null)).doesNotStartWith("exit 0").contains("exec request failed");
      List<String> shell = common("ssh", "-p");
      shell.addAll(List.of("-T", "scanner@127.0.0.1"));
      assertThat(run(shell, "ls\n")).doesNotStartWith("exit 0").contains("shell request failed");
    }
  }

  @Test
  void openSshSshRunsACommandThroughTheFlow() throws Exception {
    RequiredTools.need("ssh", "no ssh program here");
    var t = new SshInTest();
    t.port = port;
    t.client = new TestClient();
    try {
      t.key = "ssh-openssh-" + port + "-";
      t.flow(new SshInTest.Shape(true, false, 30));
      List<String> c = common("ssh", "-p");
      c.addAll(List.of("-n", "builder@127.0.0.1", "deploy now"));
      String out = run(c, null);
      assertThat(out).contains("you said: deploy now").startsWith("exit 0");
      List<String> withInput = common("ssh", "-p");
      withInput.addAll(List.of("builder@127.0.0.1", "count"));
      assertThat(run(withInput, "three words here")).contains("you said: count / three words here");
      // no shell in Commands mode: one line saying how to give a command, and a non-zero exit
      String words = "This SSH In runs commands: give one, as in ssh -p " + port + " host 'your command'."
          + " Interactive mode (a prompt) is a setting of this node: set Mode to interactive.";
      List<String> shell = common("ssh", "-p");
      shell.addAll(List.of("-T", "builder@127.0.0.1"));
      assertThat(run(shell, "ls\n")).startsWith("exit 2").contains(words).doesNotContain("you said");
      List<String> terminal = common("ssh", "-p");
      terminal.addAll(List.of("-tt", "builder@127.0.0.1"));
      assertThat(run(terminal, "ls\n")).startsWith("exit 2").contains(words + "\r\n");

    } finally {
      t.down();
    }
  }
}
