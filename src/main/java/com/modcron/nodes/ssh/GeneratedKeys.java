// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.apache.sshd.common.config.keys.PublicKeyEntry;
import org.apache.sshd.common.config.keys.writer.openssh.OpenSSHKeyPairResourceWriter;

/**
 * Sign-in keys Modcron generates for an SSH service: one Ed25519 key per service name, in the
 * plugin's data folder of the namespace ({@value #FOLDER}), as an OpenSSH private key file
 * readable by Modcron's user only (0600 where the file system has POSIX permissions). The private
 * key is never logged, never put in a message or an error, and never exported (plugin data is not).
 */
final class GeneratedKeys {
  private GeneratedKeys() {}

  /** The folder in the plugin's data folder that holds the generated keys. */
  static final String FOLDER = "generated-keys";

  private static final Set<PosixFilePermission> OWNER_ONLY = PosixFilePermissions.fromString("rw-------");

  /** The help of the service's switch, in the words agreed for it. */
  static final String HELP =
      "On: the nodes sign in with an Ed25519 key Modcron generates for this service (in Operate,"
          + " right-click one of its SSH nodes › generate-key, then add the public key the node log"
          + " shows to the server's authorized_keys; replace-key and show-public-key are in the"
          + " same menu);"
          + " the Private key field is then not used. The"
          + " private key is kept in Modcron's data folder, readable by Modcron's user only;"
          + " protect the data folder and its backups as you would ~/.ssh. Prefer a pasted key in"
          + " a secret if the data folder is backed up somewhere you trust less. A server service"
          + " shared into several namespaces gets its own key in each namespace that generates"
          + " one; add each public key to the server's authorized_keys.";

  /** The key file of a service in a namespace's plugin data folder. */
  static Path file(Path pluginData, String service) {
    return pluginData.resolve(FOLDER).resolve(fileName(service));
  }

  /** A file name for any service name: its safe characters, and a hash so two never meet. */
  static String fileName(String service) {
    String s = service == null ? "" : service;
    String safe = s.replaceAll("[^A-Za-z0-9._-]", "_");
    if (safe.length() > 60) safe = safe.substring(0, 60);
    return safe + "-" + SshConnections.sha256(s).substring(0, 12) + ".key";
  }

  /** The comment on the public key line: {@code modcron-<service>}, without spaces. */
  static String comment(String service) {
    return "modcron-" + (service == null ? "" : service.strip().replaceAll("\\s+", "-"));
  }

  /** Whether the service has a key now. */
  static boolean exists(Path pluginData, String service) {
    return Files.isRegularFile(file(pluginData, service));
  }

  /**
   * Generates a new key for the service and writes it in place of any before, atomically.
   *
   * @param replace false: refused if a key exists
   * @return the public key line
   * @throws IOException in words that hold no key
   */
  static synchronized String generate(Path pluginData, String service, boolean replace)
      throws IOException {
    JdkEd25519.register();
    Path file = file(pluginData, service);
    if (!replace && Files.exists(file)) {
      throw new FileAlreadyExistsException(
          "Service '" + service + "' has a generated key already; use replace-key to make a new one.");
    }
    KeyPair pair;
    byte[] text;
    try {
      pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      OpenSSHKeyPairResourceWriter.INSTANCE.writePrivateKey(pair, comment(service), null, out);
      text = out.toByteArray();
    } catch (java.security.GeneralSecurityException e) {
      throw new IOException("Could not generate an Ed25519 key (" + e.getClass().getSimpleName() + ")");
    }
    Files.createDirectories(file.getParent());
    Path temp = file.resolveSibling("." + file.getFileName() + "." + UUID.randomUUID() + ".new");
    boolean posix = Files.getFileStore(file.getParent()).supportsFileAttributeView("posix");
    try {
      // owner-only from its first byte: the file is made with its permissions, never widened later
      if (posix) {
        Files.createFile(temp, PosixFilePermissions.asFileAttribute(OWNER_ONLY));
      } else {
        Files.createFile(temp);
      }
      Files.write(temp, text);
      try {
        Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
      } catch (AtomicMoveNotSupportedException e) {
        Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
      }
    } finally {
      java.util.Arrays.fill(text, (byte) 0);
      Files.deleteIfExists(temp);
    }
    return publicLine(pair, service);
  }

  /** The public key line of the service's key, or null if it has none. */
  static String publicLine(Path pluginData, String service) throws IOException {
    KeyPair k = load(pluginData, service);
    return k == null ? null : publicLine(k, service);
  }

  static String publicLine(KeyPair pair, String service) {
    return PublicKeyEntry.toString(pair.getPublic()) + " " + comment(service);
  }

  /**
   * The service's key, or null if it has none.
   *
   * @throws IOException in words that hold no key, if it cannot be read
   */
  static KeyPair load(Path pluginData, String service) throws IOException {
    Path file = file(pluginData, service);
    if (!Files.exists(file)) return null;
    String text = Files.readString(file, StandardCharsets.UTF_8);
    try {
      List<KeyPair> pairs = PrivateKeys.load(text, null);
      return pairs.getFirst();
    } catch (PrivateKeys.Unreadable e) {
      throw new IOException(
          "The key Modcron generated for service '"
              + service
              + "' cannot be read from its data folder; run replace-key to make a new one.");
    }
  }
}
