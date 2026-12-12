// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.modcron.node.Attachment;
import com.modcron.node.MemoryEstimate;
import com.modcron.node.MemoryLease;
import com.modcron.node.Message;
import com.modcron.node.NodeMemory;
import com.modcron.node.Overloaded;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The answer's bytes are counted in working memory, exactly, before they are made. */
class SshAnswerTest {
  static final JsonMapper JSON = JsonMapper.builder().build();

  /** Records what is reserved and given back; refuses past {@code room}. */
  static final class Memory implements NodeMemory {
    final long room;
    final List<Long> reserved = new ArrayList<>();
    long held;

    Memory(long room) {
      this.room = room;
    }

    @Override
    public MemoryLease reserve(long bytes) {
      if (held + bytes > room) throw new Overloaded("no room for " + bytes + " bytes");
      reserved.add(bytes);
      held += bytes;
      long[] mine = {bytes};
      return new MemoryLease() {
        @Override
        public long bytes() {
          return mine[0];
        }

        @Override
        public void grow(long more) {
          throw new UnsupportedOperationException();
        }

        @Override
        public Attachment attachment(String name, String contentType, byte[] b) {
          throw new UnsupportedOperationException();
        }

        @Override
        public void close() {
          held -= mine[0];
          mine[0] = 0;
        }
      };
    }

    @Override
    public MemoryLease reserve(long bytes, Duration wait) {
      return reserve(bytes);
    }
  }

  /** A message with this payload and nothing else. */
  static Message messageOf(JsonNode payload) {
    return (Message)
        java.lang.reflect.Proxy.newProxyInstance(
            Message.class.getClassLoader(),
            new Class<?>[] {Message.class},
            (proxy, method, args) -> {
              if (method.getName().equals("payload")) return payload;
              if (method.isDefault()) return java.lang.reflect.InvocationHandler.invokeDefault(proxy, method, args);
              if (method.getName().equals("attachments")) return java.util.Map.of();
              if (method.getName().equals("headers") || method.getName().equals("metadata")) return java.util.Map.of();
              return null;
            });
  }

  static Message message(String payload) {
    return messageOf(JSON.readTree(payload));
  }

  @Test
  void theCountedLengthIsTheLengthOfTheBytesMade() throws Exception {
    for (String json :
        List.of(
            "\"plain\"",
            "\"é and € and 😀\"",
            "\"\"",
            "{\"a\":[1,2,{\"b\":\"é\"}],\"c\":null}",
            "12.5",
            "[true,\"x\"]")) {
      JsonNode v = JSON.readTree(json);
      Message m = messageOf(JSON.createObjectNode().set("stdout", v));
      SshAnswer a = SshAnswer.from(m, null, null, 0, null);
      assertThat(SshAnswer.length(v)).as(json).isEqualTo(a.stdout().length);
      String expected = v.isString() ? v.asString() : v.toString();
      assertThat(new String(a.stdout(), StandardCharsets.UTF_8)).as(json).isEqualTo(expected);
    }
  }

  @Test
  void theBytesAreReservedBeforeTheyAreMadeAndGivenBackWhenReleased() throws Exception {
    Memory memory = new Memory(1 << 20);
    Message m = message("{\"stdout\":\"é€\",\"stderr\":{\"k\":1}}");
    SshAnswer a = SshAnswer.from(m, null, null, 0, null, memory);
    long out = "é€".getBytes(StandardCharsets.UTF_8).length;
    long err = "{\"k\":1}".length();
    assertThat(memory.reserved).containsExactly(MemoryEstimate.bytes(out) + MemoryEstimate.bytes(err));
    assertThat(memory.held).isEqualTo(MemoryEstimate.bytes(out) + MemoryEstimate.bytes(err));
    a.release();
    assertThat(memory.held).isZero();
  }

  @Test
  void anAnswerWithNoRoomIsRefusedAndHoldsNothing() {
    Memory memory = new Memory(1000);
    Message m = message("{\"stdout\":\"" + "y".repeat(2000) + "\"}");
    assertThatThrownBy(() -> SshAnswer.from(m, null, null, 0, null, memory))
        .isInstanceOf(Overloaded.class);
    assertThat(memory.held).isZero();
  }

  @Test
  void aWrittenAnswerGivesItsRoomBackAndOneNotWrittenGivesItBackAtOnce() throws Exception {
    Memory memory = new Memory(1 << 20);
    var out = new java.io.ByteArrayOutputStream();
    var exited = new java.util.concurrent.CountDownLatch(1);
    var w = new SshIn.Waiting("test", out, new java.io.ByteArrayOutputStream(), (code, why, closeImmediately) -> exited.countDown());
    SshAnswer a = SshAnswer.from(message("{\"stdout\":\"hello\"}"), null, null, 0, null, memory);
    assertThat(w.answer(a)).isTrue();
    assertThat(exited.await(5, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
    long end = System.nanoTime() + Duration.ofSeconds(5).toNanos();
    while (memory.held > 0 && System.nanoTime() < end) Thread.sleep(5);
    assertThat(memory.held).isZero();
    assertThat(out.toString(StandardCharsets.UTF_8)).isEqualTo("hello");

    SshAnswer second = SshAnswer.from(message("{\"stdout\":\"again\"}"), null, null, 0, null, memory);
    assertThat(memory.held).isPositive();
    assertThat(w.answer(second)).isFalse(); // answered already: nothing written, room given back
    assertThat(memory.held).isZero();
  }
}
