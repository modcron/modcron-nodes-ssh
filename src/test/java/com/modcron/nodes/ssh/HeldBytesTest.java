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
    final java.util.List<Duration> waits = new java.util.concurrent.CopyOnWriteArrayList<>();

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
        public void grow(long more, Duration wait) {
          waits.add(wait); // the server waits; one wait is one refusal, whatever its length
          grow(more);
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
  void aStepThatCannotHaveRoomYetAsksOnceAndLetsTheServerWait() {
    Full memory = new Full();
    try (HeldBytes held = new HeldBytes(memory, Duration.ofSeconds(3))) {
      held.write(0, ByteBuffer.allocate(HeldBytes.CHUNK)); // the first step: given
      assertThatThrownBy(() -> held.write(HeldBytes.CHUNK, ByteBuffer.allocate(10)))
          .isInstanceOf(Overloaded.class);
      assertThat(memory.waits).as("one wait, of the whole wait").containsExactly(Duration.ofSeconds(3));
      assertThat(memory.refused.get()).as("one refusal, not one per pause").isEqualTo(1);
      assertThat(held.gaveWay()).isFalse();
    }
  }

  @Test
  void aClientHoldingLessThanAnotherAsksOnceWithoutWaitingAndGivesWay() {
    Full memory = new Full();
    try (HeldBytes more = new HeldBytes(memory, Duration.ofSeconds(3));
        HeldBytes less = new HeldBytes(memory, Duration.ofSeconds(3))) {
      more.write(0, ByteBuffer.allocate(HeldBytes.CHUNK));
      more.write(0, ByteBuffer.allocate(1)); // no growth needed: the chunk is held
      less.write(0, ByteBuffer.allocate(1));
      // `more` holds a chunk and `less` the same: the one that came first goes first
      assertThatThrownBy(() -> less.write(HeldBytes.CHUNK, ByteBuffer.allocate(1)))
          .isInstanceOf(Overloaded.class);
      assertThat(less.gaveWay()).isTrue();
      assertThat(memory.waits).as("it did not wait").isEmpty();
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

  /**
   * Room that opens later: a plain ask is refused until then, a waiting ask blocks until it opens
   * (or its wait ends). Records the waiting asks.
   */
  static final class Gate implements NodeMemory {
    final java.util.concurrent.CountDownLatch opened = new java.util.concurrent.CountDownLatch(1);
    final java.util.concurrent.CountDownLatch someoneWaits = new java.util.concurrent.CountDownLatch(1);
    final AtomicInteger waiting = new AtomicInteger();

    @Override
    public MemoryLease reserve(long bytes) {
      return lease();
    }

    @Override
    public MemoryLease reserve(long bytes, Duration wait) {
      return lease();
    }

    private MemoryLease lease() {
      return new MemoryLease() {
        @Override
        public long bytes() {
          return 0;
        }

        @Override
        public void grow(long more) {
          if (opened.getCount() > 0) throw new Overloaded("no room");
        }

        @Override
        public void grow(long more, Duration wait) {
          waiting.incrementAndGet();
          someoneWaits.countDown();
          try {
            if (!opened.await(wait.toMillis(), java.util.concurrent.TimeUnit.MILLISECONDS)) {
              throw new Overloaded("no room within the wait");
            }
          } catch (InterruptedException e) {
            throw new Overloaded("interrupted");
          }
        }

        @Override
        public Attachment attachment(String name, String contentType, byte[] bytes) {
          throw new UnsupportedOperationException();
        }

        @Override
        public void close() {}
      };
    }
  }

  @Test
  void aSecondClientNeverWaitsBesideTheOneWaitingAndGivingWayLetsTheFirstHaveRoom() throws Exception {
    Gate memory = new Gate();
    try (HeldBytes a = new HeldBytes(memory, Duration.ofSeconds(60));
        HeldBytes b = new HeldBytes(memory, Duration.ofSeconds(60))) {
      a.write(0, ByteBuffer.allocate(HeldBytes.CHUNK)); // a holds a step: the most
      var failure = new java.util.concurrent.atomic.AtomicReference<Throwable>();
      Thread waiter =
          new Thread(
              () -> {
                try {
                  a.write(HeldBytes.CHUNK, ByteBuffer.allocate(1)); // no room yet: a waits
                } catch (Throwable e) {
                  failure.set(e);
                }
              });
      waiter.start();
      assertThat(memory.someoneWaits.await(30, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
      b.write(0, ByteBuffer.allocate(HeldBytes.CHUNK)); // b gets its first step (a plain ask)
      // b now holds as much as a; a came first, and a is waiting: b asks once and gives way
      assertThatThrownBy(() -> b.write(HeldBytes.CHUNK, ByteBuffer.allocate(1)))
          .isInstanceOf(Overloaded.class);
      assertThat(b.gaveWay()).isTrue();
      assertThat(memory.waiting.get()).as("only a waited").isEqualTo(1);
      b.close(); // b's room is given back
      memory.opened.countDown(); // and now there is room for a
      waiter.join(30_000);
      assertThat(waiter.isAlive()).isFalse();
      assertThat(failure.get()).as("a was given room, not refused").isNull();
    }
  }
}
