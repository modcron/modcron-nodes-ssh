// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.MemoryLease;
import com.modcron.node.NodeMemory;
import com.modcron.node.Overloaded;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Bytes a client sends (an SFTP upload, an SSH command's input), held in working memory. Each step
 * of {@value #CHUNK} bytes is on a lease before it is held, so what a client sends is counted before
 * it takes room: when the server has none, the client is refused in words and the server goes on.
 * Steps are blocks of their own, never a larger array copied from a smaller one; the one copy, the
 * whole as one array for the message, is counted too ({@link #toArray}).
 *
 * <p>A step first grows the one lease (alone, it may grow past the server's share when the heap has
 * room). Refused, the clients sending at once take turns: one that holds less than another gives up
 * at once, its client refused and its room given back, and the one holding most asks again until
 * {@code wait} ends (one wait at the server, not many asks), growing the same lease, so once it
 * holds alone it may pass the share. Clients that each held part and all waited would all be refused.
 * Not for use by two threads at once.
 */
final class HeldBytes implements AutoCloseable {
  /** The step: what is reserved, and held, at a time. */
  static final int CHUNK = 64 * 1024;

  private final NodeMemory memory;
  private final Duration wait;
  private MemoryLease lease;
  private final List<byte[]> chunks = new ArrayList<>();
  private long size;
  private volatile long counted;
  private final long since = SEQ.incrementAndGet();
  private boolean gaveWay;

  /** Every client's bytes held now, in this plugin: who holds most. */
  private static final java.util.Set<HeldBytes> HOLDING = java.util.concurrent.ConcurrentHashMap.newKeySet();

  private static final java.util.concurrent.atomic.AtomicLong SEQ = new java.util.concurrent.atomic.AtomicLong();

  HeldBytes(NodeMemory memory, Duration wait) {
    this.memory = memory;
    this.wait = wait;
  }

  /** The bytes held, as far as the farthest one written. */
  long size() {
    return size;
  }

  /** What is reserved for this now, in bytes. */
  long reserved() {
    return counted;
  }

  /** Whether the last refusal was this one giving way to a client holding more. */
  boolean gaveWay() {
    return gaveWay;
  }

  /** Whether another client's bytes come first: it holds more, or as much and came first. */
  private boolean another() {
    for (HeldBytes h : HOLDING) {
      if (h != this && (h.counted > counted || h.counted == counted && h.since < since)) return true;
    }
    return false;
  }

  /** Writes these bytes at this position; the room for them is had first. */
  void write(long position, ByteBuffer src) throws Overloaded {
    while (src.hasRemaining()) {
      int i = (int) (position / CHUNK);
      int at = (int) (position % CHUNK);
      while (chunks.size() <= i) chunks.add(null);
      byte[] c = chunks.get(i);
      if (c == null) {
        hold(CHUNK);
        c = new byte[CHUNK];
        chunks.set(i, c);
      }
      int n = Math.min(CHUNK - at, src.remaining());
      src.get(c, at, n);
      position += n;
      size = Math.max(size, position);
    }
  }

  /** Appends these bytes. */
  void append(byte[] b, int off, int len) throws Overloaded {
    write(size, ByteBuffer.wrap(b, off, len));
  }

  /** Forgets bytes past this size (a client's truncate). */
  void truncate(long s) {
    if (s < size) size = s;
  }

  /**
   * The bytes as one array of exactly {@link #size}, and the lease that counts it (for {@link
   * MemoryLease#attachment}); the room for the copy is had before it is made.
   */
  Whole toArray() throws Overloaded {
    MemoryLease l = holdWhole(size + 16);
    byte[] all = new byte[(int) size];
    long left = size;
    for (int i = 0; left > 0; i++) {
      int n = (int) Math.min(CHUNK, left);
      byte[] c = i < chunks.size() ? chunks.get(i) : null;
      if (c != null) System.arraycopy(c, 0, all, i * CHUNK, n);
      left -= n;
    }
    chunks.clear(); // the blocks are garbage now; their room is given back at close
    return new Whole(all, l);
  }

  /** The whole, and the lease that counts it. */
  record Whole(byte[] bytes, MemoryLease lease) {}

  /** Room for {@code n} more bytes, before they are held. */
  void hold(long n) throws Overloaded {
    holdWhole(n);
  }

  private MemoryLease holdWhole(long n) throws Overloaded {
    gaveWay = false;
    // Turn-taking. Only one client waits for room at a time, and only the one holding most: a
    // client holding less than another, or finding another waiting, asks once without waiting and,
    // refused, gives way at once (its client refused, its room given back), which is what lets the
    // waiting one have room. Several waiting at once would each hold part and all be refused at
    // the end. One wait is one refusal at the server, however long it lasts. (The server does not
    // keep a waiting client's turn: a plain ask by another can succeed meanwhile, and the next ask
    // by that one then finds this one waiting and gives way.)
    boolean waits = !another() && WAITING.compareAndSet(false, true);
    try {
      if (lease == null) {
        HOLDING.add(this);
        lease = waits ? memory.reserve(n, wait) : memory.reserve(n);
      } else {
        // the one lease grows, also while waiting: a lease that grows while it is the only one
        // holding may pass the server's share when the heap has room; a second reservation never could
        if (waits) lease.grow(n, wait);
        else lease.grow(n);
      }
    } catch (Overloaded e) {
      gaveWay = !waits;
      throw e;
    } finally {
      if (waits) WAITING.set(false);
    }
    counted += n;
    return lease;
  }

  /** Whether a client of this plugin is waiting for room now. */
  private static final java.util.concurrent.atomic.AtomicBoolean WAITING =
      new java.util.concurrent.atomic.AtomicBoolean();

  /** Gives all the room back and forgets the bytes. */
  @Override
  public void close() {
    HOLDING.remove(this);
    counted = 0;
    chunks.clear();
    size = 0;
    if (lease != null) lease.close();
    lease = null;
  }
}
