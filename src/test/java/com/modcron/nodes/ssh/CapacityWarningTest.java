// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.node.DraftView;
import com.modcron.node.Problem;
import com.modcron.node.Severity;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * SFTP In and SSH In warn in the draft, never refuse, when the largest upload or input is more
 * than the working memory the server gives a node at once; nothing when it fits or is not known.
 */
class CapacityWarningTest {
  static final long MIB = 1024 * 1024;
  static final JsonMapper JSON = JsonMapper.builder().build();

  static DraftView server(long workingMemory) {
    return new DraftView() {
      @Override
      public long workingMemory() {
        return workingMemory;
      }

      @Override
      public boolean reachableDownstream(String t) {
        return true;
      }

      @Override
      public boolean reachableUpstream(String t) {
        return true;
      }

      @Override
      public boolean secretExists(String n) {
        return true;
      }

      @Override
      public boolean variableExists(String n) {
        return true;
      }

      @Override
      public boolean outputWired(String o) {
        return true;
      }

      @Override
      public boolean replyConnected() {
        return true;
      }

      @Override
      public List<JsonNode> otherConfigs(String t) {
        return List.of();
      }
    };
  }

  static List<Problem> ofField(List<Problem> all, String field) {
    return all.stream().filter(p -> field.equals(p.field())).toList();
  }

  @Test
  void sftpInWarnsWhenTheLargestFileIsMoreThanTheWorkingMemory() {
    var c = JSON.convertValue(Map.of("largestFileMib", 64), SftpIn.Config.class);
    var node = new SftpIn();
    var warned = ofField(node.validate(c, server(16 * MIB)), "largestFileMib");
    assertThat(warned).singleElement().satisfies(p -> {
      assertThat(p.severity()).isEqualTo(Severity.WARNING);
      assertThat(p.message())
          .startsWith("Largest file of 64 MiB is more than the 16 MiB of working memory this server gives a node while others hold memory");
    });
    assertThat(ofField(node.validate(c, server(64 * MIB)), "largestFileMib")).isEmpty();
    assertThat(ofField(node.validate(c, server(0)), "largestFileMib")).as("not known").isEmpty();
  }

  @Test
  void sshInWarnsWhenTheLargestInputIsMoreThanTheWorkingMemory() {
    var c = JSON.convertValue(Map.of("largestInputKib", 16384), SshIn.Config.class);
    var node = new SshIn();
    var warned = ofField(node.validate(c, server(8 * MIB)), "largestInputKib");
    assertThat(warned).singleElement().satisfies(p -> {
      assertThat(p.severity()).isEqualTo(Severity.WARNING);
      assertThat(p.message())
          .startsWith("Largest input of 16 MiB is more than the 8 MiB of working memory this server gives a node while others hold memory");
    });
    assertThat(ofField(node.validate(c, server(16 * MIB)), "largestInputKib")).isEmpty();
    assertThat(ofField(node.validate(c, server(0)), "largestInputKib")).as("not known").isEmpty();
  }
}
