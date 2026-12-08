// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.sshd.common.NamedResource;
import org.apache.sshd.common.config.keys.FilePasswordProvider;
import org.apache.sshd.common.util.security.SecurityUtils;

/**
 * Reads the service's private key. Every failure is said in words that never hold the key, its
 * passphrase or the library's own message (which may quote the text it read).
 */
final class PrivateKeys {
  private PrivateKeys() {}

  /** A private key that could not be read; its words hold nothing of the key. */
  static final class Unreadable extends Exception {
    private static final long serialVersionUID = 1L;

    Unreadable(String words) {
      super(words, null, false, false);
    }
  }

  private static final Pattern PEM =
      Pattern.compile("-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \\1-----", Pattern.DOTALL);

  /**
   * The key pairs in the text of a key file. A key pasted into a one-line field (its line breaks
   * turned into spaces) is put back in shape first.
   */
  static List<KeyPair> load(String text, String passphrase) throws Unreadable {
    JdkEd25519.register();
    if (text == null || text.isBlank()) throw new Unreadable("No private key is given.");
    String normal = normalise(text);
    if (normal.contains("PuTTY-User-Key-File")) {
      throw new Unreadable(
          "The private key is in PuTTY's format (.ppk); export it in OpenSSH format (PuTTYgen:"
              + " Conversions, Export OpenSSH key) and give that.");
    }
    if (!normal.contains("-----BEGIN ")) {
      throw new Unreadable(
          "The private key is not the text of a key file: it should start with a line such as"
              + " -----BEGIN OPENSSH PRIVATE KEY-----.");
    }
    if (normal.contains("PUBLIC KEY-----") && !normal.contains("PRIVATE KEY-----")) {
      throw new Unreadable(
          "The private key field holds a public key; give the private key (the file without"
              + " .pub).");
    }
    boolean hasPassphrase = passphrase != null && !passphrase.isEmpty();
    FilePasswordProvider passwords =
        hasPassphrase ? FilePasswordProvider.of(passphrase) : FilePasswordProvider.EMPTY;
    List<KeyPair> out = new ArrayList<>();
    try {
      Iterable<KeyPair> pairs =
          SecurityUtils.loadKeyPairIdentities(
              null,
              NamedResource.ofName("private key"),
              new ByteArrayInputStream(normal.getBytes(StandardCharsets.UTF_8)),
              passwords);
      if (pairs != null) pairs.forEach(out::add);
    } catch (Exception | LinkageError e) {
      throw new Unreadable(why(e, normal, hasPassphrase));
    }
    if (out.isEmpty()) {
      throw new Unreadable(
          "The private key could not be read: no key of a supported kind (OpenSSH, or PEM RSA, EC"
              + " or PKCS#8) was found in it.");
    }
    return out;
  }

  private static String why(Throwable e, String text, boolean hasPassphrase) {
    boolean encrypted =
        text.contains("ENCRYPTED") || text.contains("Proc-Type: 4,ENCRYPTED") || isOpenSshEncrypted(text);
    String name = e.getClass().getSimpleName();
    if (encrypted && !hasPassphrase) {
      return "The private key is protected by a passphrase, and none is given: set Passphrase.";
    }
    if (encrypted) {
      return "The private key could not be opened: the Passphrase is not the right one.";
    }
    if (name.contains("NoSuchAlgorithm") || name.contains("Unsupported")) {
      return "The private key is of a kind not supported here; use an Ed25519, ECDSA or RSA key.";
    }
    return "The private key could not be read: it is not a complete OpenSSH or PEM key file"
        + " (was part of it lost when it was copied?).";
  }

  /** Whether an OpenSSH key names a cipher other than none (it is protected by a passphrase). */
  private static boolean isOpenSshEncrypted(String text) {
    Matcher m = PEM.matcher(text);
    if (!m.find() || !m.group(1).equals("OPENSSH PRIVATE KEY")) return false;
    try {
      byte[] b = java.util.Base64.getMimeDecoder().decode(m.group(2).strip());
      // "openssh-key-v1\0", then the cipher name as a length-prefixed string
      int at = 15;
      int len = ((b[at] & 0xff) << 24) | ((b[at + 1] & 0xff) << 16) | ((b[at + 2] & 0xff) << 8) | (b[at + 3] & 0xff);
      String cipher = new String(b, at + 4, len, StandardCharsets.US_ASCII);
      return !cipher.equals("none");
    } catch (RuntimeException e) {
      return false;
    }
  }

  /**
   * The key text with its line breaks where a key file has them: a key pasted into a one-line
   * field arrives with spaces instead, and a PEM header line ({@code Proc-Type}, {@code DEK-Info})
   * keeps its own line.
   */
  static String normalise(String text) {
    String t = text.replace("\r\n", "\n").replace('\r', '\n').strip();
    Matcher m = PEM.matcher(t);
    if (!m.find()) return t + "\n";
    StringBuilder out = new StringBuilder();
    m.reset();
    while (m.find()) {
      String label = m.group(1);
      String body = m.group(2).strip();
      out.append("-----BEGIN ").append(label).append("-----\n");
      List<String> headers = new ArrayList<>();
      // headers (Name: value) come before the base64; with spaces for line breaks they run on
      Matcher h = Pattern.compile("^(Proc-Type: \\S+|DEK-Info: \\S+)\\s*").matcher(body);
      while (h.find()) {
        headers.add(h.group(1));
        body = body.substring(h.end());
        h = Pattern.compile("^(Proc-Type: \\S+|DEK-Info: \\S+)\\s*").matcher(body);
      }
      for (String header : headers) out.append(header).append('\n');
      if (!headers.isEmpty()) out.append('\n');
      String b64 = body.replaceAll("\\s+", "");
      for (int i = 0; i < b64.length(); i += 64) {
        out.append(b64, i, Math.min(b64.length(), i + 64)).append('\n');
      }
      out.append("-----END ").append(label).append("-----\n");
    }
    return out.toString();
  }
}
