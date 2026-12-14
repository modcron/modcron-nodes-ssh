// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

/**
 * The line handling of an SSH In session, fed the bytes a client sends. With a terminal the client
 * sends each key as it is pressed and shows only what comes back, so this echoes, handles
 * backspace, Ctrl-C (drop the line) and Ctrl-D (close, on an empty line), and leaves out escape
 * sequences (arrow keys and the like). Without a terminal the input is plain lines, ended by a line
 * feed, and the end of the input ends the last one. A line is at most {@link #MOST_BYTES}; a longer
 * one is not passed on but said to be too long when it ends.
 */
final class LineEditor {

  /** The longest line, in bytes of UTF-8. */
  static final int MOST_BYTES = 64 * 1024;

  /** What the editor makes of the bytes. */
  interface Sink {
    /**
     * A whole line, without its line end: the first {@code length} bytes (UTF-8) of {@code bytes},
     * valid only during the call (the editor's own buffer, not a copy).
     */
    void line(byte[] bytes, int length);

    /** A line longer than {@link #MOST_BYTES} ended; it was dropped. */
    void tooLong();

    /** Ctrl-C (terminal only): the line being typed was dropped. */
    void interrupt();

    /** Ctrl-D on an empty line (terminal), or the end of the input (no terminal). */
    void end();

    /** Bytes to show the person (terminal only). */
    void echo(byte[] bytes);
  }

  private static final byte[] NEW_LINE = {'\r', '\n'};
  private static final byte[] RUB_OUT = {'\b', ' ', '\b'};
  private static final byte[] CTRL_C = {'^', 'C', '\r', '\n'};

  private final boolean terminal;
  /** The line being typed: made once at its largest, so what it holds never changes. */
  private final byte[] line = new byte[MOST_BYTES];

  private int size;
  private boolean tooLong;
  private boolean afterCr;
  private boolean ended;
  /** 0: none; 1: after ESC; 2: in a sequence (after ESC [ or ESC O), until its final byte. */
  private int escape;

  LineEditor(boolean terminal) {
    this.terminal = terminal;
  }

  boolean terminal() {
    return terminal;
  }

  /** Whether nothing is typed on the current line. */
  boolean empty() {
    return size == 0 && !tooLong;
  }

  /** Takes these bytes; stops at the end (Ctrl-D), leaving the rest. Returns how many it took. */
  int feed(byte[] b, int off, int len, Sink sink) {
    int i = off;
    int end = off + len;
    while (i < end && !ended) {
      byte c = b[i++];
      if (terminal) terminalByte(c, sink);
      else plainByte(c, sink);
    }
    return i - off;
  }

  /**
   * The input ended. Without a terminal, a line typed without a line end is passed on first, and
   * the end comes at the next call (once that line is answered); otherwise the end now.
   */
  void finish(Sink sink) {
    if (ended) return;
    if (!terminal && (size > 0 || tooLong)) {
      endLine(sink);
      return;
    }
    ended = true;
    sink.end();
  }

  boolean ended() {
    return ended;
  }

  private void plainByte(byte c, Sink sink) {
    if (c == '\n') {
      endLine(sink);
    } else {
      append(c);
    }
  }

  private void terminalByte(byte c, Sink sink) {
    if (escape == 1) {
      escape = (c == '[' || c == 'O') ? 2 : 0;
      return;
    }
    if (escape == 2) {
      if (c >= 0x40 && c <= 0x7e) escape = 0;
      return;
    }
    boolean wasCr = afterCr;
    afterCr = false;
    switch (c) {
      case '\r' -> {
        afterCr = true;
        sink.echo(NEW_LINE);
        endLine(sink);
      }
      case '\n' -> {
        if (!wasCr) {
          sink.echo(NEW_LINE);
          endLine(sink);
        }
      }
      case 0x7f, '\b' -> rubOut(sink);
      case 0x03 -> {
        clear();
        sink.echo(CTRL_C);
        sink.interrupt();
      }
      case 0x04 -> {
        if (empty()) {
          ended = true;
          sink.end();
        }
      }
      case 0x1b -> escape = 1;
      default -> {
        if ((c & 0xff) < 0x20 && c != '\t') return; // other control keys do nothing
        boolean shown = !tooLong && size < MOST_BYTES;
        append(c);
        if (shown) sink.echo(new byte[] {c});
      }
    }
  }

  private void append(byte c) {
    if (tooLong) return;
    if (size >= MOST_BYTES) {
      tooLong = true;
      size = 0;
      return;
    }
    line[size++] = c;
  }

  /** Removes the last character (all its UTF-8 bytes) and rubs it out on the screen. */
  private void rubOut(Sink sink) {
    if (tooLong || size == 0) return;
    int n = size - 1;
    while (n > 0 && (line[n] & 0xc0) == 0x80) n--; // continuation bytes belong to the one before
    size = n;
    sink.echo(RUB_OUT);
  }

  private void endLine(Sink sink) {
    if (tooLong) {
      clear();
      sink.tooLong();
      return;
    }
    int n = size;
    if (!terminal && n > 0 && line[n - 1] == '\r') n--;
    byte[] got = line;
    size = 0;
    sink.line(got, n);
    clear();
  }

  private void clear() {
    size = 0;
    tooLong = false;
  }
}
