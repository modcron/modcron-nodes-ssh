// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.node.Message;
import com.modcron.testing.NodeHarness;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

/** SFTP: every operation, and a replace whose write fails leaves the old file. */
class SftpTest {
  TestServer server;
  Path files;
  Path data;
  long unit;

  @BeforeEach
  void up() throws Exception {
    unit = SshConnections.unitMillis;
    SshConnections.unitMillis = 50;
    files = TestServer.tempFolder("files");
    server = new TestServer(files);
    data = TestServer.tempFolder("data");
  }

  @AfterEach
  void down() throws Exception {
    SshConnections.unitMillis = unit;
    server.close();
  }

  NodeHarness sftp(Map<String, Object> config) {
    Map<String, Object> c = new HashMap<>(config);
    c.put("service", "box");
    return NodeHarness.of(Sftp.class)
        .service("box", server.withPassword())
        .pluginData(data)
        .config(c)
        .start();
  }

  JsonNode run(Map<String, Object> config, String payload) {
    try (NodeHarness h = sftp(config)) {
      h.send(payload);
      return h.next("out", Duration.ofSeconds(30)).payload();
    }
  }

  String error(Map<String, Object> config, String payload) {
    try (NodeHarness h = sftp(config)) {
      h.send(payload);
      return h.nextError().error().what();
    }
  }

  // ---- read

  @Test
  void readPutsTheFileInAnAttachment() throws Exception {
    Files.writeString(files.resolve("report.csv"), "a,b\n1,2\n");
    try (NodeHarness h = sftp(Map.of("operation", "read", "path", "/report.csv"))) {
      h.send("{}");
      Message out = h.next("out");
      assertThat(out.payload().path("size").asLong()).isEqualTo(8);
      assertThat(out.payload().path("attachment").asString()).isEqualTo("report.csv");
      assertThat(out.payload().path("modified").asString()).isNotEmpty();
      var a = out.attachments().get("report.csv");
      assertThat(new String(a.copyBytes(), StandardCharsets.UTF_8)).isEqualTo("a,b\n1,2\n");
    }
  }

  @Test
  void readNamesTheAttachmentAsAsked() throws Exception {
    Files.writeString(files.resolve("x.bin"), "z");
    try (NodeHarness h =
        sftp(Map.of("operation", "read", "path", "/{{payload.f}}", "attachment", "data"))) {
      h.send("{\"f\": \"x.bin\"}");
      assertThat(h.next("out").attachments()).containsKey("data");
    }
  }

  @Test
  void limitTestAFileOverTheSizeLimitIsRefusedBeforeAnythingIsRead() throws Exception {
    Files.write(files.resolve("big.bin"), new byte[(1 << 20) + 1]);
    String what = error(Map.of("operation", "read", "path", "/big.bin", "sizeLimitMib", 1), "{}");
    assertThat(what)
        .contains("/big.bin is 1048577 bytes, more than the size limit of 1 MiB")
        .contains("nothing was read");
  }

  @Test
  void readingAFolderOrAMissingFileIsSaid() throws Exception {
    Files.createDirectory(files.resolve("dir"));
    assertThat(error(Map.of("operation", "read", "path", "/dir"), "{}")).contains("is a folder");
    assertThat(error(Map.of("operation", "read", "path", "/nope.txt"), "{}"))
        .contains("no such file or folder");
  }

  @Test
  void limitTestTheTimeLimitClosesTheSftpChannelAndSaysSo() throws Exception {
    Files.writeString(files.resolve("slow.txt"), "x");
    server.slowReadsMillis = 5_000;
    long t0 = System.nanoTime();
    String what =
        error(Map.of("operation", "read", "path", "/slow.txt", "timeLimitSeconds", 1), "{}");
    assertThat(Duration.ofNanos(System.nanoTime() - t0)).isLessThan(Duration.ofSeconds(4));
    assertThat(what).contains("did not finish within 1 s").contains("its SFTP channel was closed");
  }

  // ---- write

  @Test
  void writeReplacesAFileWithThePayloadText() throws Exception {
    Files.writeString(files.resolve("out.txt"), "old");
    JsonNode r = run(Map.of("operation", "write", "path", "/out.txt", "content", "payload.text"), "{\"text\": \"new text\"}");
    assertThat(Files.readString(files.resolve("out.txt"))).isEqualTo("new text");
    assertThat(r.path("size").asLong()).isEqualTo(8);
    assertThat(r.path("mode").asString()).isEqualTo("replace");
    assertThat(leftovers()).isEmpty();
  }

  @Test
  void writeWritesAnAttachment() throws Exception {
    byte[] bytes = new byte[100_000];
    for (int i = 0; i < bytes.length; i++) bytes[i] = (byte) i;
    try (NodeHarness h = sftp(Map.of("operation", "write", "path", "/blob.bin", "attachment", "blob"))) {
      h.send(h.message("{}").withAttachment("blob", "application/octet-stream", bytes));
      h.next("out");
    }
    assertThat(Files.readAllBytes(files.resolve("blob.bin"))).isEqualTo(bytes);
  }

  @Test
  void aFailedReplaceLeavesTheOldFileAndNoTemporaryFile() throws Exception {
    Files.writeString(files.resolve("keep.txt"), "the old content");
    server.failWritesAfter = 40_000;
    String big = "y".repeat(100_000);
    String what =
        error(Map.of("operation", "write", "path", "/keep.txt"), "\"" + big + "\"");
    assertThat(what).contains("SFTP write of /keep.txt");
    assertThat(Files.readString(files.resolve("keep.txt"))).isEqualTo("the old content");
    assertThat(leftovers()).isEmpty();
  }

  @Test
  void createNewRefusesAFileThatExists() throws Exception {
    Files.writeString(files.resolve("there.txt"), "x");
    String what = error(Map.of("operation", "write", "path", "/there.txt", "mode", "create-new"), "\"y\"");
    assertThat(what).contains("exists already");
    assertThat(Files.readString(files.resolve("there.txt"))).isEqualTo("x");
    run(Map.of("operation", "write", "path", "/fresh.txt", "mode", "create-new"), "\"y\"");
    assertThat(Files.readString(files.resolve("fresh.txt"))).isEqualTo("y");
  }

  @Test
  void appendAddsToTheEnd() throws Exception {
    Files.writeString(files.resolve("log.txt"), "one\n");
    run(Map.of("operation", "write", "path", "/log.txt", "mode", "append"), "\"two\\n\"");
    run(Map.of("operation", "write", "path", "/new.txt", "mode", "append"), "\"first\\n\"");
    assertThat(Files.readString(files.resolve("log.txt"))).isEqualTo("one\ntwo\n");
    assertThat(Files.readString(files.resolve("new.txt"))).isEqualTo("first\n");
  }

  @Test
  void writeOfAJsonValueWritesItsJsonText() throws Exception {
    run(Map.of("operation", "write", "path", "/obj.json"), "{\"a\": 1}");
    assertThat(Files.readString(files.resolve("obj.json"))).isEqualTo("{\"a\":1}");
  }

  // ---- list

  @Test
  void listGivesNamesSizesTimesAndKinds() throws Exception {
    Files.writeString(files.resolve("a.csv"), "123");
    Files.writeString(files.resolve("b.txt"), "1");
    Files.createDirectory(files.resolve("sub"));
    JsonNode all = run(Map.of("operation", "list", "path", "/"), "{}");
    assertThat(all.size()).isEqualTo(3);
    JsonNode csv = null;
    for (JsonNode e : all) if (e.path("name").asString().equals("a.csv")) csv = e;
    assertThat(csv.path("size").asLong()).isEqualTo(3);
    assertThat(csv.path("kind").asString()).isEqualTo("file");
    assertThat(csv.path("modified").asString()).isNotEmpty();
    JsonNode only = run(Map.of("operation", "list", "path", "/", "pattern", "*.csv"), "{}");
    assertThat(only.size()).isEqualTo(1);
    JsonNode dirs = run(Map.of("operation", "list", "path", "/", "pattern", "sub"), "{}");
    assertThat(dirs.get(0).path("kind").asString()).isEqualTo("folder");
  }

  @Test
  void limitTestListRefusesAFolderOverTenThousandEntriesInWords() throws Exception {
    Path many = Files.createDirectory(files.resolve("many"));
    for (int i = 0; i <= Sftp.MAX_ENTRIES; i++) Files.createFile(many.resolve("f" + i));
    String what = error(Map.of("operation", "list", "path", "/many"), "{}");
    assertThat(what).contains("more than 10000 entries");
  }

  // ---- delete, rename, mkdir

  @Test
  void deleteRemovesAFileOrAnEmptyFolder() throws Exception {
    Files.writeString(files.resolve("gone.txt"), "x");
    Files.createDirectory(files.resolve("empty"));
    assertThat(run(Map.of("operation", "delete", "path", "/gone.txt"), "{}").path("deleted").asBoolean()).isTrue();
    assertThat(run(Map.of("operation", "delete", "path", "/empty"), "{}").path("deleted").asBoolean()).isTrue();
    assertThat(files.resolve("gone.txt")).doesNotExist();
    assertThat(files.resolve("empty")).doesNotExist();
  }

  @Test
  void deletingAMissingPathIsAnErrorUnlessMissingIsFine() throws Exception {
    assertThat(error(Map.of("operation", "delete", "path", "/none"), "{}"))
        .contains("/none is not there; nothing was deleted");
    assertThat(
            run(Map.of("operation", "delete", "path", "/none", "missingIsFine", true), "{}")
                .path("deleted")
                .asBoolean())
        .isFalse();
  }

  @Test
  void renameMovesAndRefusesToOverwrite() throws Exception {
    Files.writeString(files.resolve("a.txt"), "a");
    Files.writeString(files.resolve("b.txt"), "b");
    assertThat(error(Map.of("operation", "rename", "path", "/a.txt", "to", "/b.txt"), "{}"))
        .contains("/b.txt exists already");
    JsonNode r = run(Map.of("operation", "rename", "path", "/a.txt", "to", "/c.txt"), "{}");
    assertThat(r.path("renamed").asBoolean()).isTrue();
    assertThat(Files.readString(files.resolve("c.txt"))).isEqualTo("a");
    assertThat(error(Map.of("operation", "rename", "path", "/a.txt", "to", "/d.txt"), "{}"))
        .contains("/a.txt is not there");
    assertThat(
            run(Map.of("operation", "rename", "path", "/a.txt", "to", "/d.txt", "missingIsFine", true), "{}")
                .path("renamed")
                .asBoolean())
        .isFalse();
  }

  @Test
  void mkdirMakesAFolderAndWithParentsIsIdempotent() throws Exception {
    assertThat(run(Map.of("operation", "mkdir", "path", "/one"), "{}").path("created").asBoolean()).isTrue();
    assertThat(error(Map.of("operation", "mkdir", "path", "/one"), "{}")).contains("exists already");
    assertThat(error(Map.of("operation", "mkdir", "path", "/x/y"), "{}")).contains("turn on Parents");
    JsonNode r = run(Map.of("operation", "mkdir", "path", "/x/y/z", "parents", true), "{}");
    assertThat(r.path("created").asBoolean()).isTrue();
    assertThat(files.resolve("x/y/z")).isDirectory();
    r = run(Map.of("operation", "mkdir", "path", "/x/y/z", "parents", true), "{}");
    assertThat(r.path("created").asBoolean()).isFalse();
    Files.writeString(files.resolve("file"), "f");
    assertThat(error(Map.of("operation", "mkdir", "path", "/file/sub", "parents", true), "{}"))
        .contains("it is a file, not a folder");
  }

  /** Temporary files a replace left beside the names. */
  List<Path> leftovers() throws Exception {
    try (Stream<Path> all = Files.walk(files)) {
      return all.filter(p -> p.getFileName().toString().contains(".modcron-")).toList();
    }
  }
}
