// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.config.keys.PublicKeyEntry;
import org.apache.sshd.common.digest.BuiltinDigests;

/**
 * Host keys: their fingerprints, the service's expected host key, and the keys remembered at first
 * connect.
 *
 * <p>A remembered key is kept in the plugin's own data for the node's namespace, in the file {@value
 * #FILE}, one line per server: {@code host:port key-type base64}. A server is known by its host
 * and port only: every service that reaches it, whatever its user, checks the same key.
 */
final class HostKeys {
  private HostKeys() {}

  /** The file in the plugin's data folder that holds the remembered host keys. */
  static final String FILE = "remembered-host-keys.txt";

  /** The most servers one namespace remembers: the file stays small. */
  static final int MAX_REMEMBERED = 10_000;

  /** A key's SHA-256 fingerprint as OpenSSH shows it: {@code SHA256:} and unpadded base64. */
  static String fingerprint(PublicKey key) {
    JdkEd25519.register();
    try {
      return KeyUtils.getFingerPrint(BuiltinDigests.sha256, key);
    } catch (RuntimeException e) {
      return "(no fingerprint: " + e.getMessage() + ")";
    }
  }

  /** The key as one OpenSSH public key line: {@code ssh-ed25519 AAAA…}. */
  static String line(PublicKey key) {
    JdkEd25519.register();
    return PublicKeyEntry.toString(key);
  }

  /** A remembered or expected key, as a fingerprint to compare and say. */
  record Expected(String fingerprint) {
    boolean matches(PublicKey key) {
      return fingerprint.equals(HostKeys.fingerprint(key));
    }
  }

  /**
   * The service's Expected host key: a fingerprint ({@code SHA256:…}) or a known_hosts line, or a
   * bare public key line ({@code ssh-ed25519 AAAA…}).
   *
   * @throws IllegalArgumentException in words that do not repeat the text, if it is neither
   */
  static Expected parseExpected(String text) {
    JdkEd25519.register();
    String t = text.strip();
    if (t.regionMatches(true, 0, "SHA256:", 0, 7)) {
      String b64 = t.substring(7).strip();
      while (b64.endsWith("=")) b64 = b64.substring(0, b64.length() - 1);
      if (!b64.matches("[A-Za-z0-9+/]{43}")) {
        throw new IllegalArgumentException(
            "Expected host key starts with SHA256: but the rest is not a SHA-256 fingerprint (43"
                + " characters of base64, as ssh-keygen -lf shows it).");
      }
      return new Expected("SHA256:" + b64);
    }
    if (t.regionMatches(true, 0, "MD5:", 0, 4)) {
      throw new IllegalArgumentException(
          "Expected host key is an MD5 fingerprint; give the SHA256: fingerprint (ssh-keygen -lf"
              + " shows it) or a known_hosts line.");
    }
    if (t.startsWith("@")) {
      throw new IllegalArgumentException(
          "Expected host key is a known_hosts line with a marker (@cert-authority or @revoked);"
              + " give the server's own key line or its SHA256: fingerprint.");
    }
    String[] parts = t.split("\\s+");
    for (int i = 0; i < parts.length; i++) {
      String type = parts[i];
      if (looksLikeKeyType(type) && i + 1 < parts.length) {
        PublicKey key;
        try {
          key =
              PublicKeyEntry.parsePublicKeyEntry(type + " " + parts[i + 1])
                  .resolvePublicKey(null, null, null);
        } catch (Exception e) {
          throw new IllegalArgumentException(
              "Expected host key looks like a known_hosts line, but its "
                  + type
                  + " key could not be read.");
        }
        if (key == null) {
          throw new IllegalArgumentException(
              "Expected host key names the key type " + type + ", which is not supported here.");
        }
        return new Expected(fingerprint(key));
      }
    }
    throw new IllegalArgumentException(
        "Expected host key is neither a SHA256: fingerprint nor a known_hosts line (host"
            + " ssh-ed25519 AAAA…).");
  }

  private static boolean looksLikeKeyType(String s) {
    String t = s.toLowerCase(Locale.ROOT);
    return t.startsWith("ssh-") || t.startsWith("ecdsa-") || t.startsWith("sk-");
  }

  /** How a server is known in the remembered keys: its host in lower case, and its port. */
  static String serverId(String host, int port) {
    String h = host == null ? "" : host.strip().toLowerCase(Locale.ROOT);
    return (h.contains(":") ? "[" + h + "]" : h) + ":" + port;
  }

  /**
   * The remembered host keys of one namespace: the file in its plugin data folder. One store per
   * folder in this class loader, so two nodes never write the file at once.
   */
  static final class Store {
    private static final Map<Path, Store> STORES = new ConcurrentHashMap<>();

    private final Path file;

    private Store(Path folder) {
      this.file = folder.resolve(FILE);
    }

    static Store in(Path folder) {
      return STORES.computeIfAbsent(folder.toAbsolutePath().normalize(), Store::new);
    }

    /** The remembered key of this server as a public key line, or null. */
    synchronized String get(String serverId) throws IOException {
      return read().get(serverId);
    }

    /**
     * Remembers the key unless one is remembered already.
     *
     * @return the key line remembered now (this one, or the one remembered before)
     */
    synchronized String rememberIfAbsent(String serverId, String keyLine) throws IOException {
      Map<String, String> all = read();
      String before = all.get(serverId);
      if (before != null) return before;
      if (all.size() >= MAX_REMEMBERED) {
        throw new IOException(
            "this namespace remembers the host keys of "
                + MAX_REMEMBERED
                + " servers already; set Expected host key instead");
      }
      all.put(serverId, keyLine);
      write(all);
      return keyLine;
    }

    /** Forgets this server's key; whether one was remembered. */
    synchronized boolean forget(String serverId) throws IOException {
      Map<String, String> all = read();
      if (all.remove(serverId) == null) return false;
      write(all);
      return true;
    }

    private Map<String, String> read() throws IOException {
      Map<String, String> out = new LinkedHashMap<>();
      if (!Files.exists(file)) return out;
      for (String l : Files.readAllLines(file, StandardCharsets.UTF_8)) {
        String s = l.strip();
        if (s.isEmpty() || s.startsWith("#")) continue;
        int sp = s.indexOf(' ');
        if (sp > 0) out.put(s.substring(0, sp), s.substring(sp + 1).strip());
      }
      return out;
    }

    /** Written beside the file and moved into place: a reader never sees half of it. */
    private void write(Map<String, String> all) throws IOException {
      List<String> lines = new ArrayList<>();
      lines.add("# Host keys the SSH nodes remembered at first connect: host:port key-type key");
      all.forEach((k, v) -> lines.add(k + " " + v));
      Path tmp = file.resolveSibling(FILE + ".new");
      Files.write(tmp, lines, StandardCharsets.UTF_8);
      try {
        Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
      } catch (AtomicMoveNotSupportedException e) {
        Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
      }
    }
  }

  /** The fingerprint of a public key line, or the line's own words if it cannot be read. */
  static String fingerprintOfLine(String keyLine) {
    JdkEd25519.register();
    try {
      PublicKey k = PublicKeyEntry.parsePublicKeyEntry(keyLine).resolvePublicKey(null, null, null);
      return k == null ? "(a key of a type not supported here)" : fingerprint(k);
    } catch (Exception e) {
      return "(a remembered key that cannot be read)";
    }
  }
}
