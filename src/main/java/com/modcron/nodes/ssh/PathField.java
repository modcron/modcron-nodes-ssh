// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.Message;
import com.modcron.node.NodeError;
import com.modcron.node.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Fills in a path setting from the message and refuses a value that would lead out of the place the
 * setting names: whoever sends the message may choose a name there, not another place. What the
 * flow's author typed in the setting is never refused.
 */
final class PathField {
  private PathField() {}

  /** What the help of every path setting says about values. */
  static final String HELP =
      " Refused: a value from the message that brings a .. into the path, or that, after other"
          + " text, starts the path again from another place (a drive such as C:/, or //host). If the setting begins with the value,"
          + " the message may name any place; the draft check warns if a trigger before this node takes"
          + " messages from outside the server. {{vars.x}} and {{secrets.x}} are not checked.";

  /** Roots whose values the server's operator sets, not the message. */
  private static final Set<String> SET_BY_THE_OPERATOR = Set.of("vars", "secrets");

  /**
   * A run of the filled-in text.
   *
   * @param placeholder the {{path}} the message filled in, or null for text the message has no say in
   */
  private record Piece(String text, String placeholder) {}

  /**
   * The setting with its values filled in, without white space around it.
   *
   * @throws NodeError if the template is wrong, the result is empty, or a value from the message
   *     brings in a ".." or, after other text, starts a new root
   */
  static String render(String field, String template, Message in) throws NodeError {
    List<Piece> pieces;
    try {
      pieces = pieces(template == null ? "" : template, in);
    } catch (IllegalArgumentException e) {
      throw new NodeError("Bad template in " + field + ": " + Why.of(e), e);
    }
    StringBuilder all = new StringBuilder();
    for (Piece p : pieces) all.append(p.text());
    String path = all.toString().strip();
    if (path.isEmpty()) throw new NodeError(field + " is empty once the message is filled in.");
    int first = all.indexOf(path); // where the path starts, after the white space
    refuseClimbing(field, path, first, pieces);
    refuseNewRoot(field, first, pieces);
    return path;
  }

  /** Refuses a ".." between separators unless both dots stand together in the author's text. */
  private static void refuseClimbing(String field, String path, int first, List<Piece> pieces) throws NodeError {
    int start = 0;
    for (int i = 0; i <= path.length(); i++) {
      if (i < path.length() && !separator(path.charAt(i))) continue;
      if (i - start == 2 && path.startsWith("..", start)) {
        int last = pieceAt(first + start + 1, pieces);
        for (int p = pieceAt(first + start, pieces); p <= last; p++) {
          if (pieces.get(p).placeholder() != null) {
            throw refused(field, pieces.get(p), "brings a \"..\" into the path");
          }
        }
      }
      start = i + 1;
    }
  }

  /**
   * Refuses a value that a server could read as a new root after the text before it. One leading
   * slash is no new root: /backup//in/a.csv is still in /backup. A setting that begins with the
   * value names no place, so the message gives the whole path, as with a trigger's payload.path.
   */
  private static void refuseNewRoot(String field, int first, List<Piece> pieces) throws NodeError {
    int at = 0;
    for (Piece p : pieces) {
      if (p.placeholder() != null && at > first && startsNewRoot(p.text())) {
        throw refused(field, p, "starts the path again from another place (a drive such as C:/, or two slashes and a host)");
      }
      at += p.text().length();
    }
  }

  private static NodeError refused(String field, Piece p, String what) {
    return new NodeError(
        field
            + " is refused: the value of "
            + p.placeholder()
            + " in the message "
            + what
            + ", so the message could choose a place outside the one the setting names. Nothing was sent to the server.");
  }

  /** A backslash too: some servers read it as a slash. */
  private static boolean separator(char c) {
    return c == '/' || c == '\\';
  }

  private static boolean startsNewRoot(String s) {
    if (s.length() < 2) return false;
    if (separator(s.charAt(0)) && separator(s.charAt(1))) return true;
    char drive = Character.toLowerCase(s.charAt(0));
    return s.length() > 2 && drive >= 'a' && drive <= 'z' && s.charAt(1) == ':' && separator(s.charAt(2));
  }

  /** The index of the piece that holds the character at this place of the whole text. */
  private static int pieceAt(int place, List<Piece> pieces) {
    int end = 0;
    for (int p = 0; p < pieces.size(); p++) {
      end += pieces.get(p).text().length();
      if (place < end) return p;
    }
    throw new IllegalStateException("No character " + place);
  }

  /** Splits a template as {@link Path#render} reads it; each placeholder is rendered by it alone. */
  private static List<Piece> pieces(String template, Message in) {
    List<Piece> pieces = new ArrayList<>();
    StringBuilder typed = new StringBuilder();
    int i = 0;
    while (i < template.length()) {
      if (template.startsWith("\\{{", i)) {
        typed.append("{{");
        i += 3;
      } else if (template.startsWith("{{", i)) {
        String close = template.startsWith("{{{", i) ? "}}}" : "}}";
        int end = template.indexOf(close, i + close.length());
        // unclosed: the rest, which Path.render refuses in its own words
        String slot = template.substring(i, end < 0 ? template.length() : end + close.length());
        String value = Path.render(slot, in);
        String root = Path.parse(Path.templatePaths(slot).getFirst()).root();
        pieces.add(new Piece(typed.toString(), null));
        typed.setLength(0);
        pieces.add(new Piece(value, SET_BY_THE_OPERATOR.contains(root) ? null : slot));
        i += slot.length();
      } else {
        typed.append(template.charAt(i++));
      }
    }
    pieces.add(new Piece(typed.toString(), null));
    return pieces;
  }
}
