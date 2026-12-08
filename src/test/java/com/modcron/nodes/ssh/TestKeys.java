// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.sshd.common.config.keys.PublicKeyEntry;
import org.apache.sshd.common.config.keys.writer.openssh.OpenSSHKeyEncryptionContext;
import org.apache.sshd.common.config.keys.writer.openssh.OpenSSHKeyPairResourceWriter;

/**
 * Sign-in keys for the tests, made when a test JVM first asks (no key is kept in the repository),
 * as the text of a key file:
 *
 * <ul>
 *   <li>{@code ed25519}: OpenSSH format, no passphrase
 *   <li>{@code ed25519-passphrase}: OpenSSH format, protected by {@link #PASSPHRASE} (bcrypt)
 *   <li>{@code ecdsa}: an ECDSA P-256 key, OpenSSH format
 *   <li>{@code rsa-pem}: a 2048-bit RSA key, PEM (BEGIN RSA PRIVATE KEY)
 *   <li>{@code other}: an Ed25519 key the test server does not know
 * </ul>
 */
final class TestKeys {
  private TestKeys() {}

  static final String PASSPHRASE = "correct horse";

  private static final Map<String, KeyPair> PAIRS = new ConcurrentHashMap<>();
  private static final Map<String, String> TEXTS = new ConcurrentHashMap<>();

  static synchronized KeyPair pair(String name) {
    return PAIRS.computeIfAbsent(
        name,
        n -> {
          try {
            JdkEd25519.register();
            return switch (n) {
              case "ed25519", "ed25519-passphrase", "other" ->
                  KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
              case "ecdsa" -> {
                KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
                g.initialize(new ECGenParameterSpec("secp256r1"));
                yield g.generateKeyPair();
              }
              case "rsa-pem" -> {
                KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
                g.initialize(2048);
                yield g.generateKeyPair();
              }
              default -> throw new IllegalArgumentException("No test key " + n);
            };
          } catch (Exception e) {
            throw new IllegalStateException(e);
          }
        });
  }

  /** The text of the key file. */
  static synchronized String text(String name) {
    return TEXTS.computeIfAbsent(
        name,
        n -> {
          try {
            KeyPair k = pair(n);
            if (n.equals("rsa-pem")) return pem("RSA PRIVATE KEY", pkcs1(k.getPrivate().getEncoded()));
            OpenSSHKeyEncryptionContext enc = null;
            if (n.equals("ed25519-passphrase")) {
              enc = new OpenSSHKeyEncryptionContext();
              enc.setPassword(PASSPHRASE);
              enc.setCipherName("AES");
              enc.setCipherType("256");
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            OpenSSHKeyPairResourceWriter.INSTANCE.writePrivateKey(k, "test key", enc, out);
            return out.toString(StandardCharsets.UTF_8);
          } catch (Exception e) {
            throw new IllegalStateException(e);
          }
        });
  }

  /** The public key as an OpenSSH line: {@code ssh-ed25519 AAAA…}. */
  static String publicLine(String name) {
    return PublicKeyEntry.toString(pair(name).getPublic());
  }

  static String pem(String label, byte[] der) {
    return "-----BEGIN "
        + label
        + "-----\n"
        + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der)
        + "\n-----END "
        + label
        + "-----\n";
  }

  /**
   * The PKCS#1 RSAPrivateKey inside a PKCS#8 PrivateKeyInfo: SEQUENCE { INTEGER, SEQUENCE {…},
   * OCTET STRING { RSAPrivateKey } }.
   */
  static byte[] pkcs1(byte[] pkcs8) {
    int[] at = {0};
    expect(pkcs8, at, 0x30);
    length(pkcs8, at);
    skip(pkcs8, at); // version
    skip(pkcs8, at); // algorithm
    expect(pkcs8, at, 0x04);
    int len = length(pkcs8, at);
    return java.util.Arrays.copyOfRange(pkcs8, at[0], at[0] + len);
  }

  private static void expect(byte[] b, int[] at, int tag) {
    if ((b[at[0]++] & 0xff) != tag) throw new IllegalArgumentException("Unexpected DER");
  }

  private static int length(byte[] b, int[] at) {
    int first = b[at[0]++] & 0xff;
    if (first < 0x80) return first;
    int n = first & 0x7f;
    int len = 0;
    for (int i = 0; i < n; i++) len = (len << 8) | (b[at[0]++] & 0xff);
    return len;
  }

  private static void skip(byte[] b, int[] at) {
    at[0]++; // tag
    int len = length(b, at);
    at[0] += len;
  }
}
