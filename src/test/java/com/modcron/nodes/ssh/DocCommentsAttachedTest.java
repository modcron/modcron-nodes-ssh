package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import com.sun.source.tree.BlockTree;
import com.sun.source.tree.ClassTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.Tree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.TreeScanner;
import com.sun.source.util.Trees;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Every doc comment of this plugin's sources stands on a declaration. The compiler runs the Node
 * API's annotation processor, and with a processor at work javac never reports a stray one, so
 * this compiles the sources again without it. javac reports none inside a code block, nor one
 * before a closing brace, an import or an initializer: two scans of the sources find those.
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
  void noDocCommentStandsWhereJavacDoesNotLook() throws Exception {
    List<String> found = new ArrayList<>();
    for (Path source : sources())
      for (int line : strayLines(Files.readString(source))) found.add(source + ":" + line);
    assertThat(found).isEmpty();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource
  void theScansFindOnlyStrayDocComments(
      String name, String source, List<Integer> lines) throws IOException {
    assertThat(strayLines(source)).isEqualTo(lines);
  }

  static Stream<Arguments> theScansFindOnlyStrayDocComments() {
    String quotes = "\"\"\"";
    return Stream.of(
        arguments("end of a class", "class A {\n  int x;\n  /** Stray. */\n}\n", List.of(3)),
        arguments("other comments between", "class A {\n/** S. */ // a\n/* b */ }", List.of(2)),
        arguments("before a statement", "class A { int f; A() {\n/** S. */\nf = 1; } }", List.of(2)),
        arguments("before a local variable", "class A { void m() {\n/** S. */\nint x = 1; } }", List.of(2)),
        arguments("in a lambda's block", "class A { Runnable r = () -> {\n/** S. */\nrun(); }; }", List.of(2)),
        arguments("in an initializer", "class A { static {\n/** S. */\nint x; } }", List.of(2)),
        arguments("before an initializer", "class A {\n/** S. */\nstatic {} }", List.of(2)),
        arguments("before an import", "/** S. */\nimport java.util.List;\nclass A {}", List.of(1)),
        arguments("after the constants", "enum E { A,\n/** S. */\n; }", List.of(2)),
        arguments(
            "on a member of a class inside a method",
            "class A { void m() { new Object() {\n/** X. */\nint x;\n}; } }",
            List.of()),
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

  /**
   * The lines of the doc comments that stand in a code block, or before a closing or opening brace,
   * a semicolon, an import or a static initializer.
   */
  private static List<Integer> strayLines(String text) throws IOException {
    List<Range> ranges = codeAndClassRanges(text);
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
        if (doc >= 0 && (inCode(ranges, doc) || BEFORE_NOTHING.matcher(text).region(i, text.length()).lookingAt()))
          lines.add(1 + (int) text.substring(0, doc).chars().filter(ch -> ch == '\n').count());
        doc = -1;
        if (text.startsWith("\"\"\"", i)) i = afterLiteral(text, "\"\"\"", i);
        else if (c == '"' || c == '\'') i = afterLiteral(text, String.valueOf(c), i);
        else i++;
      }
    }
    return lines;
  }

  private static final Pattern BEFORE_NOTHING =
      Pattern.compile("[{};]|import\\b|static\\s*\\{");

  /** Where a code block or a class body stands in a source. */
  private record Range(long start, long end, boolean code) {}

  /** Whether the innermost block or class around {@code at} is a block. */
  private static boolean inCode(List<Range> ranges, int at) {
    return ranges.stream()
        .filter(r -> r.start() < at && at < r.end())
        .max(Comparator.comparingLong(Range::start))
        .map(Range::code)
        .orElse(false);
  }

  private static List<Range> codeAndClassRanges(String text) throws IOException {
    var file =
        new SimpleJavaFileObject(URI.create("string:///Source.java"), JavaFileObject.Kind.SOURCE) {
          @Override
          public CharSequence getCharContent(boolean ignoreEncodingErrors) {
            return text;
          }
        };
    var task =
        (JavacTask)
            ToolProvider.getSystemJavaCompiler()
                .getTask(null, null, new DiagnosticCollector<>(), null, null, List.of(file));
    var positions = Trees.instance(task).getSourcePositions();
    List<Range> ranges = new ArrayList<>();
    for (CompilationUnitTree unit : task.parse()) {
      new TreeScanner<Void, Void>() {
        @Override
        public Void visitBlock(BlockTree tree, Void unused) {
          add(tree, true);
          return super.visitBlock(tree, unused);
        }

        @Override
        public Void visitClass(ClassTree tree, Void unused) {
          add(tree, false);
          return super.visitClass(tree, unused);
        }

        private void add(Tree tree, boolean code) {
          ranges.add(
              new Range(
                  positions.getStartPosition(unit, tree), positions.getEndPosition(unit, tree), code));
        }
      }.scan(unit, null);
    }
    return ranges;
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
