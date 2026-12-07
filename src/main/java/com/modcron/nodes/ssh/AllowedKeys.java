// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.Problem;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import org.apache.sshd.common.config.keys.AuthorizedKeyEntry;
import org.apache.sshd.common.config.keys.KeyUtils;

/**
 * The public keys a listening SSH node lets sign in: one per line, as in an {@code authorized_keys}
 * file ({@code ssh-ed25519 AAAA… comment}, options before the key allowed and ignored, blank lines
 * and {@code #} comments skipped).
 */
final class AllowedKeys {
  private final List<PublicKey> keys;

  private AllowedKeys(List<PublicKey> keys) {
    this.keys = List.copyOf(keys);
  }

  /** Whether this key may sign in. */
  boolean allows(PublicKey key) {
    for (PublicKey k : keys) if (KeyUtils.compareKeys(k, key)) return true;
    return false;
  }

  int size() {
    return keys.size();
  }

  /** The keys in the text; a line that is not one is left out (the draft check says which). */
  static AllowedKeys parse(String text) {
    List<PublicKey> out = new ArrayList<>();
    for (Line l : lines(text)) if (l.key() != null) out.add(l.key());
    return new AllowedKeys(out);
  }

  /** One line of the text: its number, and its key or why it is not one. */
  record Line(int number, PublicKey key, String problem) {}

  static List<Line> lines(String text) {
    JdkEd25519.register();
    List<Line> out = new ArrayList<>();
    if (text == null) return out;
    String[] all = text.split("\r?\n");
    for (int i = 0; i < all.length; i++) {
      String s = all[i].strip();
      if (s.isEmpty() || s.startsWith("#")) continue;
      try {
        AuthorizedKeyEntry e = AuthorizedKeyEntry.parseAuthorizedKeyEntry(s);
        PublicKey k = e == null ? null : e.resolvePublicKey(null, null, null);
        out.add(
            k == null
                ? new Line(i + 1, null, "Line " + (i + 1) + " is not a public key of a type supported here.")
                : new Line(i + 1, k, null));
      } catch (Exception e) {
        out.add(
            new Line(
                i + 1,
                null,
                "Line "
                    + (i + 1)
                    + " is not a public key line (such as ssh-ed25519 AAAA… name); was it cut when"
                    + " it was copied?"));
      }
    }
    return out;
  }

  /** The draft check of the field. */
  static void check(String field, String text, List<Problem> problems) {
    for (Line l : lines(text)) {
      if (l.problem() != null) problems.add(Problem.error(field, l.number(), 1, l.problem()));
    }
  }
}
