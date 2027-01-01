// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.NodeError;
import com.modcron.node.OwnSecrets;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.List;
import org.apache.sshd.common.config.keys.PublicKeyEntry;
import org.apache.sshd.common.config.keys.writer.openssh.OpenSSHKeyPairResourceWriter;

/**
 * Sign-in keys Modcron generates for an SSH service: one Ed25519 key per service, kept as an
 * OpenSSH private key text in the service's own secrets ({@code host.ownSecrets(service)}, name
 * {@value #NAME}), in the server's encrypted secrets file. Never logged, never in a message or an
 * error, never exported.
 *
 * <p>Version 0.1 kept the key in a file in the plugin's data folder ({@value #OLD_FOLDER}); it is
 * moved into the server's encrypted secrets file the first time it is used, and the file deleted ({@link #load}).
 */
final class GeneratedKeys {
  private GeneratedKeys() {}

  /** The name the key has in the service's own secrets. */
  static final String NAME = "key";

  /** Where version 0.1 kept the keys, in the plugin's data folder of the namespace. */
  static final String OLD_FOLDER = "generated-keys";

  /** The help of the service's switch. */
  static final String HELP =
      "On: the nodes sign in with an Ed25519 key Modcron generates for this service (in Operate,"
          + " right-click one of its SSH nodes › Generate key, then add the public key the node log"
          + " shows to the server's authorized_keys; Replace key and Show public key are in the"
          + " same menu); the Private key field is then not used. The private key is kept in the"
          + " server's encrypted secrets file with the service, never shown or exported. For a"
          + " service of the whole server, Generate key and Replace key work only when called with"
          + " a key, or by a user, that has a level for the whole server."
          + " Removing the service in a deploy loses its generated key for good; rolling back"
          + " brings the service back without it: generate again and update authorized_keys.";

  /** Version 0.1's key file of a service in a namespace's plugin data folder. */
  static Path oldFile(Path pluginData, String service) {
    return pluginData.resolve(OLD_FOLDER).resolve(oldFileName(service));
  }

  /** Version 0.1's file name for a service name: its safe characters, and a hash. */
  static String oldFileName(String service) {
    String s = service == null ? "" : service;
    String safe = s.replaceAll("[^A-Za-z0-9._-]", "_");
    if (safe.length() > 60) safe = safe.substring(0, 60);
    return safe + "-" + SshConnections.sha256(s).substring(0, 12) + ".key";
  }

  /** The comment on the public key line: {@code modcron-<service>}, without spaces. */
  static String comment(String service) {
    return "modcron-" + (service == null ? "" : service.strip().replaceAll("\\s+", "-"));
  }

  /** A new Ed25519 key, as the text of an OpenSSH private key file. */
  static String newKeyText(String service) throws NodeError {
    JdkEd25519.register();
    try {
      KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      OpenSSHKeyPairResourceWriter.INSTANCE.writePrivateKey(pair, comment(service), null, out);
      return out.toString(StandardCharsets.US_ASCII);
    } catch (IOException | java.security.GeneralSecurityException e) {
      throw new NodeError(
          "Could not generate an Ed25519 key: " + Why.of(e) + ".");
    }
  }

  /** The key pair in a key text. */
  static KeyPair parse(String text, String service) throws NodeError {
    try {
      List<KeyPair> pairs = PrivateKeys.load(text, null);
      return pairs.getFirst();
    } catch (PrivateKeys.Unreadable e) {
      throw new NodeError(
          "The key Modcron generated for service '"
              + service
              + "' cannot be read; in Operate, right-click an SSH node › Replace key to make a new"
              + " one.");
    }
  }

  static String publicLine(KeyPair pair, String service) {
    return PublicKeyEntry.toString(pair.getPublic()) + " " + comment(service);
  }

  /** What {@link #load} found, and what it says about a key it could not move. */
  record Found(String text, String note) {}

  /**
   * The service's key text, or null if it has none. A key version 0.1 kept in the plugin's data
   * folder is moved into the service's own secrets and its file deleted; when the move is refused
   * (a server service, outside an action called with a whole-server level) the file's key is used
   * as it is, and {@link Found#note} says how to move it.
   *
   * @param pluginData the namespace's plugin data folder, or null if there is none
   */
  static Found load(OwnSecrets space, Path pluginData, String service) throws NodeError {
    var kept = space.get(NAME);
    if (kept.isPresent()) {
      // a move cut short after the put (the same key: deleted quietly), or another namespace's
      // 0.1 key of a shared server service (another key: deleted, and its authorized_keys line
      // is no longer needed)
      String old = readOld(pluginData, service);
      if (old != null && sameKey(old, kept.get(), service)) {
        deleteOld(pluginData, service);
        return new Found(kept.get(), null);
      }
      if (old != null && deleteOld(pluginData, service)) {
        return new Found(
            kept.get(),
            "Deleted the key file version 0.1 kept for service '"
                + service
                + "' in this namespace: the service signs in with the one key in the server's encrypted secrets file"
                + " now. If that file's key was in a server's authorized_keys (a line ending "
                + comment(service)
                + "), remove that line there.");
      }
      return new Found(kept.get(), null);
    }
    if (pluginData == null) return null;
    Path old = oldFile(pluginData, service);
    if (!Files.isRegularFile(old)) return null;
    String text;
    try {
      text = Files.readString(old, StandardCharsets.US_ASCII);
    } catch (IOException e) {
      throw new NodeError(
          "The key Modcron generated for service '"
              + service
              + "' (version 0.1, in the plugin's data folder) cannot be read.");
    }
    try {
      space.put(NAME, text);
    } catch (com.modcron.node.NotWhenSimulating e) {
      return new Found(text, null);
    } catch (NodeError e) {
      return new Found(
          text,
          "The key Modcron generated for service '"
              + service
              + "' is still in the plugin's data folder, where version 0.1 kept it: "
              + Why.of(e)
              + " (in Operate, right-click an SSH node › Show public key moves it when you have a"
              + " level for the whole server).");
    }
    deleteOld(pluginData, service);
    return new Found(text, null);
  }

  /** Version 0.1's key file of the service, or null if there is none or it cannot be read. */
  private static String readOld(Path pluginData, String service) {
    if (pluginData == null) return null;
    Path old = oldFile(pluginData, service);
    if (!Files.isRegularFile(old)) return null;
    try {
      return Files.readString(old, StandardCharsets.US_ASCII);
    } catch (IOException e) {
      return null;
    }
  }

  /** Whether two key texts hold the same key (the same text, or the same public key). */
  private static boolean sameKey(String a, String b, String service) {
    if (a.strip().equals(b.strip())) return true;
    try {
      return java.util.Arrays.equals(
          parse(a, service).getPublic().getEncoded(), parse(b, service).getPublic().getEncoded());
    } catch (NodeError | RuntimeException e) {
      return false;
    }
  }

  /** Deletes version 0.1's file of the service's key; whether there was one. */
  static boolean deleteOld(Path pluginData, String service) {
    if (pluginData == null) return false;
    try {
      return Files.deleteIfExists(oldFile(pluginData, service));
    } catch (IOException e) {
      return false; // tried again at the next use
    }
  }
}
