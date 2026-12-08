// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.modcron.node.Attachment;
import com.modcron.node.MemoryLease;
import com.modcron.node.NodeMemory;
import com.modcron.node.Overloaded;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/** Holding what a client sends: each step on the lease first, and how a waiting step asks again. */
class HeldBytesTest {
  /** Working memory that gives the first reservation and refuses every growth, counting the asks. */
  static final class Full implements NodeMemory {
    final AtomicInteger refused = new AtomicInteger();

    @Override
    public MemoryLease reserve(long bytes) {
      return lease(bytes);
    }

    @Override
    public MemoryLease reserve(long bytes, Duration wait) {
      return lease(bytes);
    }

    private MemoryLease lease(long first) {
      long[] held = {first};
      return new MemoryLease() {
        @Override
        public long bytes() {
          return held[0];
        }

        @Override
        public void grow(long more) {
          refused.incrementAndGet();
          throw new Overloaded("no room");
        }

        @Override
        public Attachment attachment(String name, String contentType, byte[] bytes) {
          throw new UnsupportedOperationException();
        }

        @Override
        public void close() {
          held[0] = 0;
        }
      };
    }
  }

  @Test
  void aWaitingStepAsksAgainAtGrowingPausesNotEveryFewMilliseconds() {
    Full memory = new Full();
    try (HeldBytes held = new HeldBytes(memory, Duration.ofSeconds(3))) {
      held.write(0, ByteBuffer.allocate(HeldBytes.CHUNK)); // the first step: given
      long start = System.nanoTime();
      assertThatThrownBy(() -> held.write(HeldBytes.CHUNK, ByteBuffer.allocate(10)))
          .isInstanceOf(Overloaded.class);
      long took = (System.nanoTime() - start) / 1_000_000;
      assertThat(took).as("waited the whole wait").isBetween(2900L, 4500L);
      // 20, 40, 80, 160, 320, 640, 1000 ms...: about 9 asks in 3 s, where every 20 ms was 150
      assertThat(memory.refused.get()).isBetween(5, 12);
      assertThat(held.gaveWay()).isFalse();
    }
  }

  @Test
  void eachStepIsOnTheLeaseBeforeItIsHeld() {
    Full memory = new Full();
    try (HeldBytes held = new HeldBytes(memory, Duration.ZERO)) {
      held.write(0, ByteBuffer.allocate(100));
      assertThat(held.reserved()).isEqualTo(HeldBytes.CHUNK);
      assertThat(held.size()).isEqualTo(100);
      assertThatThrownBy(() -> held.write(HeldBytes.CHUNK, ByteBuffer.allocate(1)))
          .isInstanceOf(Overloaded.class);
      assertThat(held.size()).as("nothing held past what was reserved").isEqualTo(100);
    }
  }
}
