// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.Message;
import com.modcron.testing.TestServices;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Run by {@link SmallHeapTest} in a JVM of its own with a small heap: a real engine with TWO nodes
 * of a kind, both sent one message at once, with their default settings, against an in-process
 * SSH server on loopback. Prints one line for each node: "read" or "refused: " and the words.
 *
 * <p>Kinds: {@code command} (SSH Command; the command prints 1 MiB, the default output cap) and
 * {@code sftp-read} (SFTP read of a file of 16 MiB, the default size limit).
 */
public final class SmallHeapMain {
  public static void main(String[] args) throws Exception {
    String kind = args[0];
    long heapMib = Long.parseLong(args[1]);
    Path files = TestServer.tempFolder("files");
    Path data = TestServer.tempFolder("data");
    long size = 16L << 20;
    if (kind.equals("sftp-read")) {
      try (var out = Files.newOutputStream(files.resolve("big.bin"))) {
        byte[] block = new byte[1 << 20];
        for (long n = 0; n < size; n += block.length) out.write(block);
      }
    }
    try (TestServer server = new TestServer(files)) {
      Map<String, Object> config =
          kind.equals("command")
              ? Map.of("service", "box", "command", "big " + (1 << 20))
              : Map.of("service", "box", "operation", "read", "path", "/big.bin");
      String type = kind.equals("command") ? "ssh-command" : "sftp";
      var nodes = new LinkedHashMap<String, Map.Entry<String, Map<String, Object>>>();
      nodes.put("a", Map.entry(type, config));
      nodes.put("b", Map.entry(type, config));
      try (TestFlow f =
          new TestFlow(
              new TestServices().service("box", server.withPassword()),
              data,
              // as a server at this heap sets it: half the collector's headroom is working memory
              b -> b.workBytes(heapMib << 17, heapMib << 17),
              nodes)) {
        f.send("{}");
        int answers = 0;
        long until = System.nanoTime() + Duration.ofSeconds(150).toNanos();
        java.util.Set<String> done = new java.util.HashSet<>();
        while (answers < 2 && System.nanoTime() < until) {
          for (String n : new String[] {"a", "b"}) {
            if (done.contains(n)) continue;
            Message ok = f.next(n, "out", Duration.ofMillis(50));
            if (ok != null) {
              long got =
                  kind.equals("command")
                      ? ok.payload().path("stdout").asString().length()
                      : ok.attachments().get("big.bin").size();
              System.out.println(got == (kind.equals("command") ? 1 << 20 : size) ? "read" : "short: " + got);
              done.add(n);
              answers++;
              continue;
            }
            Message err = f.next(n, "error", Duration.ofMillis(50));
            if (err != null) {
              System.out.println("refused: " + err.error().what());
              done.add(n);
              answers++;
            }
          }
        }
        System.out.println("answers: " + answers);
      }
    }
    System.exit(0);
  }
}
