package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaFileObject;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Every doc comment of this plugin's sources stands on a declaration. The compiler runs the Node
 * API's annotation processor, and with a processor at work javac never reports a stray one, so this
 * compiles the sources again without it. One before a closing brace
 * javac reports in no case: a scan of the sources finds those.
 */
class DocCommentsAttachedTest {
  @Test
  void everyDocCommentStandsOnADeclaration() throws Exception {
    List<Path> sources = sources();
    var javac = ToolProvider.getSystemJavaCompiler();
    var found = new DiagnosticCollector<JavaFileObject>();
    try (var files = javac.getStandardFileManager(null, null, null)) {
      var options =
          List.of(
              "-proc:none",
              "-implicit:none",
              "-Xlint:dangling-doc-comments",
              "-Xmaxwarns",
              "1000",
              "-d",
              Files.createTempDirectory("doc-comments").toString(),
              "-classpath",
              System.getProperty("java.class.path"));
      boolean compiled =
          javac
              .getTask(null, files, found, options, null, files.getJavaFileObjectsFromPaths(sources))
              .call();
      assertThat(compiled).as("compiled: " + found.getDiagnostics()).isTrue();
    }
    assertThat(found.getDiagnostics())
        .filteredOn(d -> "compiler.warn.dangling.doc.comment".equals(d.getCode()))
        .extracting(d -> d.getSource().getName() + ":" + d.getLineNumber())
        .isEmpty();
  }

  @Test
  void noDocCommentStandsBeforeAClosingBrace() throws Exception {
    List<String> found = new ArrayList<>();
    for (Path source : sources())
      for (int line : beforeAClosingBrace(Files.readString(source))) found.add(source + ":" + line);
    assertThat(found).isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource
  void theScanFindsOnlyDocCommentsBeforeAClosingBrace(
      String name, String source, List<Integer> lines) {
    assertThat(beforeAClosingBrace(source)).isEqualTo(lines);
  }

  static Stream<Arguments> theScanFindsOnlyDocCommentsBeforeAClosingBrace() {
    String quotes = "\"\"\"";
    return Stream.of(
        arguments("end of a class", "class A {\n  int x;\n  /** Stray. */\n}\n", List.of(3)),
        arguments("other comments between", "class A {\n/** S. */ // a\n/* b */ }", List.of(2)),
        arguments("on a declaration", "class A {\n  /** X. */\n  int x;\n}\n", List.of()),
        arguments("a plain or empty comment", "class A {\n  /* a */ /**/\n}\n", List.of()),
        arguments("in a line comment", "class A {\n  // /** a */\n}\n", List.of()),
        arguments("in a string", "class A { String s = \"\\\"/** a */}\"; }", List.of()),
        arguments(
            "in a text block",
            "class A { String s = " + quotes + "\n\\" + quotes + " /** a */ }" + quotes + "; }",
            List.of()),
        arguments(
            "in a text block, after a lone quote",
            "class A { String s = " + quotes + "\n a \" /** x */ }\n" + quotes + "; }",
            List.of()),
        arguments("after a quote character", "class A { char c = '\"'; /** S. */ }", List.of(1)));
  }

  private static List<Path> sources() throws IOException {
    try (Stream<Path> main = Files.walk(Path.of("src/main/java"));
        Stream<Path> test = Files.walk(Path.of("src/test/java"))) {
      return Stream.concat(main, test).filter(p -> p.toString().endsWith(".java")).toList();
    }
  }

  /** The lines of the doc comments whose next token is a closing brace. */
  private static List<Integer> beforeAClosingBrace(String text) {
    List<Integer> lines = new ArrayList<>();
    int doc = -1; // where the last doc comment starts, while only space and comments follow it
    int i = 0;
    while (i < text.length()) {
      char c = text.charAt(i);
      if (Character.isWhitespace(c)) {
        i++;
      } else if (text.startsWith("//", i)) {
        i = after(text, "\n", i);
      } else if (text.startsWith("/*", i)) {
        if (text.startsWith("/**", i) && !text.startsWith("/**/", i)) doc = i;
        i = after(text, "*/", i + 2);
      } else {
        if (c == '}' && doc >= 0)
          lines.add(1 + (int) text.substring(0, doc).chars().filter(ch -> ch == '\n').count());
        doc = -1;
        if (text.startsWith("\"\"\"", i)) i = afterLiteral(text, "\"\"\"", i);
        else if (c == '"' || c == '\'') i = afterLiteral(text, String.valueOf(c), i);
        else i++;
      }
    }
    return lines;
  }

  private static int after(String text, String end, int from) {
    int at = text.indexOf(end, from);
    return at < 0 ? text.length() : at + end.length();
  }

  private static int afterLiteral(String text, String quote, int start) {
    int i = start + quote.length();
    while (i < text.length() && !text.startsWith(quote, i)) i += text.charAt(i) == '\\' ? 2 : 1;
    return i + quote.length();
  }
}
