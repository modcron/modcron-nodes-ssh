// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;
import org.apache.sshd.common.NamedFactory;
import org.apache.sshd.common.config.keys.PublicKeyEntry;
import org.apache.sshd.common.config.keys.u2f.SkED25519PublicKey;
import org.apache.sshd.common.config.keys.u2f.SkEcdsaPublicKey;
import org.apache.sshd.common.session.SessionContext;
import org.apache.sshd.common.signature.BuiltinSignatures;
import org.apache.sshd.common.signature.Signature;

/**
 * A stand-in for a security key (FIDO), made in the test: no hardware. Its key pair is an ordinary
 * Ed25519 or ECDSA P-256 pair; it signs as a security key does (OpenSSH PROTOCOL.u2f): the plain
 * signature over sha256(application) ‖ flags ‖ counter ‖ sha256(data), sent with the flags and
 * the counter. The flags say whether it was touched ({@link #TOUCHED}) and verified ({@link
 * #VERIFIED}).
 */
final class TestSecurityKey {
  static final byte TOUCHED = 0x01;
  static final byte VERIFIED = 0x04;
  static final String APPLICATION = "ssh:";

  final String type;
  final KeyPair inner;
  final PublicKey key;

  private TestSecurityKey(String type, KeyPair inner, PublicKey key) {
    this.type = type;
    this.inner = inner;
    this.key = key;
  }

  /** A new Ed25519 security key: sk-ssh-ed25519@openssh.com. */
  static TestSecurityKey ed25519() throws Exception {
    JdkEd25519.register();
    KeyPair p = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    return new TestSecurityKey(
        "sk-ssh-ed25519@openssh.com", p, new SkED25519PublicKey(APPLICATION, false, false, p.getPublic()));
  }

  /** A new ECDSA P-256 security key: sk-ecdsa-sha2-nistp256@openssh.com. */
  static TestSecurityKey ecdsa() throws Exception {
    KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
    g.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair p = g.generateKeyPair();
    return new TestSecurityKey(
        "sk-ecdsa-sha2-nistp256@openssh.com",
        p,
        new SkEcdsaPublicKey(APPLICATION, false, false, (ECPublicKey) p.getPublic()));
  }

  /** Its line for Allowed public keys: {@code sk-… AAAA… name}. */
  String line() {
    return PublicKeyEntry.toString(key) + " someone@security-key";
  }

  /** What a client signs in with: the security key's public key and the inner private key. */
  KeyPair pair() {
    return new KeyPair(key, inner.getPrivate());
  }

  /** The client signs with this key as a security key does, with these flags. */
  void signWith(TestClient client, byte flags) {
    List<NamedFactory<Signature>> f = new ArrayList<>(client.client.getSignatureFactories());
    f.removeIf(x -> x.getName().equals(type));
    BuiltinSignatures plain = type.startsWith("sk-ssh-ed25519") ? BuiltinSignatures.ed25519 : BuiltinSignatures.nistp256;
    f.add(0, new NamedFactory<>() {
      @Override
      public String getName() {
        return type;
      }

      @Override
      public Signature create() {
        return new Signer(plain.create(), flags);
      }
    });
    client.client.setSignatureFactories(f);
  }

  /** A security key's signature: the plain one over what the key signs, then flags and counter. */
  private static final class Signer implements Signature {
    private final Signature plain;
    private final byte flags;
    private MessageDigest data;
    private PrivateKey key;

    Signer(Signature plain, byte flags) {
      this.plain = plain;
      this.flags = flags;
    }

    @Override
    public String getAlgorithm() {
      return "test security key";
    }

    @Override
    public void initVerifier(SessionContext session, PublicKey key) {
      throw new UnsupportedOperationException("signs only");
    }

    @Override
    public void initSigner(SessionContext session, PrivateKey key) throws Exception {
      this.key = key;
      data = MessageDigest.getInstance("SHA-256");
    }

    @Override
    public void update(SessionContext session, byte[] hash, int off, int len) {
      data.update(hash, off, len);
    }

    @Override
    public boolean verify(SessionContext session, byte[] sig) {
      throw new UnsupportedOperationException("signs only");
    }

    @Override
    public byte[] sign(SessionContext session) throws Exception {
      byte[] counter = {0, 0, 0, 42};
      plain.initSigner(session, key);
      plain.update(session, MessageDigest.getInstance("SHA-256").digest(APPLICATION.getBytes(StandardCharsets.UTF_8)));
      plain.update(session, new byte[] {flags});
      plain.update(session, counter);
      plain.update(session, data.digest());
      byte[] s = plain.sign(session);
      ByteArrayOutputStream bytes = new ByteArrayOutputStream();
      DataOutputStream out = new DataOutputStream(bytes);
      out.writeInt(s.length);
      out.write(s);
      out.writeByte(flags);
      out.write(counter);
      return bytes.toByteArray();
    }
  }
}
