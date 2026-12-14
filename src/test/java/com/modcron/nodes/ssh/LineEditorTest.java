// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The line handling of a session, with and without a terminal, fed bytes as a client sends them. */
class LineEditorTest {

  /** What the editor made of the input: lines and events in order, and what it echoed. */
  static final class Got implements LineEditor.Sink {
    final List<String> events = new ArrayList<>();
    final ByteArrayOutputStream echoed = new ByteArrayOutputStream();

    @Override
    public void line(byte[] bytes, int length) {
      events.add("line:" + new String(bytes, 0, length, StandardCharsets.UTF_8));
    }

    @Override
    public void tooLong() {
      events.add("too long");
    }

    @Override
    public void interrupt() {
      events.add("interrupt");
    }

    @Override
    public void end() {
      events.add("end");
    }

    @Override
    public void echo(byte[] bytes) {
      echoed.writeBytes(bytes);
    }

    String echo() {
      return echoed.toString(StandardCharsets.UTF_8);
    }
  }

  static Got feed(boolean terminal, String input) {
    return feed(new LineEditor(terminal), input);
  }

  static Got feed(LineEditor e, String input) {
    Got g = new Got();
    byte[] b = input.getBytes(StandardCharsets.UTF_8);
    e.feed(b, 0, b.length, g);
    return g;
  }

  @Test
  void aTerminalEchoesAndEndsALineWithEnterAsCrOrCrLf() {
    Got g = feed(true, "hi\rthere\r\nnext\n");
    assertThat(g.events).containsExactly("line:hi", "line:there", "line:next");
    assertThat(g.echo()).isEqualTo("hi\r\nthere\r\nnext\r\n");
  }

  @Test
  void backspaceRubsOutWholeCharactersAlsoOutsideAscii() {
    Got g = feed(true, "aé€😀\u007f\u007f\bb\r");
    assertThat(g.events).containsExactly("line:ab");
    assertThat(g.echo()).isEqualTo("aé€😀\b \b\b \b\b \bb\r\n");
    assertThat(feed(true, "\u007f\u007fx\r").events).containsExactly("line:x"); // nothing to rub out
  }

  @Test
  void ctrlCDropsTheLineAndCtrlDEndsOnlyAnEmptyLine() {
    LineEditor e = new LineEditor(true);
    Got g = feed(e, "abc\u0003ab\u0004\u007f\u007f\u0004rest");
    assertThat(g.events).containsExactly("interrupt", "end");
    assertThat(g.echo()).startsWith("abc^C\r\nab\b \b\b \b");
    assertThat(e.ended()).isTrue();
  }

  @Test
  void escapeSequencesAndOtherControlKeysAreLeftOut() {
    Got g = feed(true, "a\u001b[A\u001b[1;5Cb\u001bOPc\u0001\td\r");
    assertThat(g.events).containsExactly("line:abc\td");
  }

  @Test
  void aLineAtTheLimitIsTakenAndOneByteMoreIsTooLong() {
    String at = "x".repeat(LineEditor.MOST_BYTES);
    assertThat(feed(false, at + "\n").events).containsExactly("line:" + at);
    LineEditor e = new LineEditor(true);
    Got g = feed(e, at + "y\rok\r");
    assertThat(g.events).containsExactly("too long", "line:ok");
    assertThat(g.echo()).hasSize(LineEditor.MOST_BYTES + "\r\nok\r\n".length()); // not past the limit
  }

  @Test
  void withoutATerminalLinesEndAtLineFeedsNothingIsEchoedAndTheEndOfInputEndsTheLastLine() {
    LineEditor e = new LineEditor(false);
    Got g = feed(e, "one\r\ntwo\n\u0003x\u007f\nlast");
    assertThat(g.events).containsExactly("line:one", "line:two", "line:\u0003x\u007f");
    assertThat(g.echo()).isEmpty();
    e.finish(g);
    assertThat(g.events).last().isEqualTo("line:last");
    assertThat(e.ended()).isFalse(); // the end comes after the last line is answered
    e.finish(g);
    assertThat(g.events).last().isEqualTo("end");
    assertThat(e.ended()).isTrue();
  }
}
