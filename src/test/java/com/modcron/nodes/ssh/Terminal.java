// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.EnumSet;
import org.apache.sshd.client.channel.ChannelShell;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;

/**
 * A person at an SSH In session, through MINA's client: a shell channel with or without a terminal
 * (pty), keys typed as bytes, and what comes back (standard output and standard error together, as
 * a terminal shows them) read in order with {@link #await}.
 */
final class Terminal implements AutoCloseable {
  final ClientSession session;
  final ChannelShell channel;
  private final Screen screen = new Screen();
  private int seen;

  Terminal(TestClient client, int port, boolean pty) throws IOException {
    session = client.signIn(port, "builder", TestKeys.pair("ed25519"), null);
    channel = session.createShellChannel();
    channel.setUsePty(pty);
    channel.setOut(screen);
    channel.setErr(screen);
    channel.open().verify(Duration.ofSeconds(10));
  }

  /** Types these keys (Enter is "\r" with a terminal). */
  void type(String keys) throws IOException {
    type(keys.getBytes(StandardCharsets.UTF_8));
  }

  void type(byte[] keys) throws IOException {
    channel.getInvertedIn().write(keys);
    channel.getInvertedIn().flush();
  }

  /** Ends the input (as the end of a file piped to ssh). */
  void endInput() throws IOException {
    channel.getInvertedIn().close();
  }

  /**
   * Waits until this text shows after what was awaited before; returns everything shown up to the
   * end of it.
   */
  String await(String text) throws InterruptedException {
    long end = System.nanoTime() + Duration.ofSeconds(15).toNanos();
    while (System.nanoTime() < end) {
      String all = screen.text();
      int at = all.indexOf(text, seen);
      if (at >= 0) {
        String got = all.substring(seen, at + text.length());
        seen = at + text.length();
        return got;
      }
      Thread.sleep(10);
    }
    throw new AssertionError("Not shown in time: '" + text + "'. Shown after the last one: '" + screen.text().substring(seen) + "'");
  }

  /** Everything shown so far. */
  String shown() {
    return screen.text();
  }

  /** Waits for the session to end; its exit code. */
  Integer exitCode() {
    channel.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), Duration.ofSeconds(15));
    return channel.getExitStatus();
  }

  boolean open() {
    return channel.isOpen() && !channel.isClosing();
  }

  @Override
  public void close() throws IOException {
    session.close(true);
  }

  private static final class Screen extends OutputStream {
    private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();

    @Override
    public synchronized void write(int b) {
      bytes.write(b);
    }

    @Override
    public synchronized void write(byte[] b, int off, int len) {
      bytes.write(b, off, len);
    }

    synchronized String text() {
      return bytes.toString(StandardCharsets.UTF_8);
    }
  }
}
