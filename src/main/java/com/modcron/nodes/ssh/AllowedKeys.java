// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.Problem;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.apache.sshd.common.config.keys.AuthorizedKeyEntry;
import org.apache.sshd.common.config.keys.KeyUtils;

/**
 * The public keys a listening SSH node lets sign in: one per line, as in an {@code authorized_keys}
 * file ({@code ssh-ed25519 AAAA… comment}, blank lines and {@code #} comments skipped). Ed25519,
 * ECDSA and RSA keys, and security keys ({@code sk-ssh-ed25519@openssh.com}, {@code
 * sk-ecdsa-sha2-nistp256@openssh.com}). Options before the key are ignored, except a security key's
 * {@code no-touch-required} and {@code verify-required}, which say what its signature must show.
 */
final class AllowedKeys {
  /** The key types this node takes, as the words for a type it does not take name them. */
  static final String TYPES_WORDS = "ssh-ed25519, ecdsa, rsa and security keys (sk-…)";

  /** Key types MINA reads but no sign-in can use: no signature of theirs is offered. */
  private static final Set<String> REFUSED_TYPES = Set.of("ssh-dss");

  /** One allowed key: the key as a client shows it, and its line with the line's options. */
  record Allowed(PublicKey key, AuthorizedKeyEntry entry) {}

  private final List<Allowed> keys;

  private AllowedKeys(List<Allowed> keys) {
    this.keys = List.copyOf(keys);
  }

  /** Whether this key may sign in. */
  boolean allows(PublicKey key) {
    return match(key) != null;
  }

  /** The allowed key that is this key, with its line, or null. */
  Allowed match(PublicKey key) {
    for (Allowed a : keys) if (KeyUtils.compareKeys(a.key(), key)) return a;
    return null;
  }

  int size() {
    return keys.size();
  }

  /** The keys in the text; a line that is not one is left out (the draft check says which). */
  static AllowedKeys parse(String text) {
    List<Allowed> out = new ArrayList<>();
    for (Line l : lines(text)) if (l.key() != null) out.add(new Allowed(l.key(), l.entry()));
    return new AllowedKeys(out);
  }

  /** One line of the text: its number, and its key (with the line read) or why it is not one. */
  record Line(int number, PublicKey key, AuthorizedKeyEntry entry, String problem) {}

  static List<Line> lines(String text) {
    JdkEd25519.register();
    List<Line> out = new ArrayList<>();
    if (text == null) return out;
    String[] all = text.split("\r?\n");
    for (int i = 0; i < all.length; i++) {
      String s = all[i].strip();
      if (s.isEmpty() || s.startsWith("#")) continue;
      int n = i + 1;
      AuthorizedKeyEntry e;
      try {
        e = AuthorizedKeyEntry.parseAuthorizedKeyEntry(s);
      } catch (Exception x) {
        e = null;
      }
      if (e == null) {
        out.add(new Line(n, null, null, notALine(n)));
        continue;
      }
      String type = e.getKeyType();
      if (type != null && REFUSED_TYPES.contains(type)) {
        out.add(new Line(n, null, null, notTaken(n, type)));
        continue;
      }
      PublicKey k;
      try {
        // without the line's options: the key as a client shows it (a security key's options
        // are read again from the line when its signature is checked)
        k = e.resolvePublicKey(null, null, null);
      } catch (Exception x) {
        k = null;
      }
      if (k != null) {
        out.add(new Line(n, k, e, null));
      } else if (type != null && KeyUtils.getPublicKeyEntryDecoder(type) == null) {
        out.add(new Line(n, null, null, notTaken(n, type)));
      } else {
        out.add(new Line(n, null, null, notALine(n)));
      }
    }
    return out;
  }

  private static String notALine(int n) {
    return "Line "
        + n
        + " is not a public key line (such as ssh-ed25519 AAAA… name); was it cut when it was"
        + " copied?";
  }

  private static String notTaken(int n, String type) {
    return "Line " + n + " is a " + SshListener.safe(type) + " key; this node takes " + TYPES_WORDS + ".";
  }

  /** The draft check of the field. */
  static void check(String field, String text, List<Problem> problems) {
    for (Line l : lines(text)) {
      if (l.problem() != null) problems.add(Problem.error(field, l.number(), 1, l.problem()));
    }
  }
}
