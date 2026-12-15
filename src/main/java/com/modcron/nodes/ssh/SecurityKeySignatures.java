// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import org.apache.sshd.common.NamedFactory;
import org.apache.sshd.common.config.keys.u2f.SecurityKeyPublicKey;
import org.apache.sshd.common.session.Session;
import org.apache.sshd.common.session.SessionContext;
import org.apache.sshd.common.signature.Signature;
import org.apache.sshd.common.util.buffer.ByteArrayBuffer;

/**
 * A security key's signature (sk-ssh-ed25519, sk-ecdsa) as the listening server checks it, with
 * why it was refused when the key was not touched, or not verified (a PIN or fingerprint) where its
 * line asks for {@code verify-required}. The library refuses these without a word; the node log
 * says it.
 */
final class SecurityKeySignatures {
  private SecurityKeySignatures() {}

  /** Flags of a security key's signature (OpenSSH PROTOCOL.u2f). */
  static final int USER_PRESENT = 0x01;

  static final int USER_VERIFIED = 0x04;

  /** Where a refusal is said: the client's session, the key's fingerprint, and why. */
  interface Refused {
    void refused(Session session, PublicKey key, String why);
  }

  /** These factories, each security key's one saying why a signature of it is refused. */
  static List<NamedFactory<Signature>> said(List<NamedFactory<Signature>> factories, Refused refused) {
    List<NamedFactory<Signature>> out = new ArrayList<>(factories.size());
    for (NamedFactory<Signature> f : factories) {
      out.add(f.getName().startsWith("sk-") ? new Said(f, refused) : f);
    }
    return out;
  }

  /** Why a security key's signature with these flags is refused for this key, or null. */
  static String why(SecurityKeyPublicKey<?> key, int flags) {
    if ((flags & USER_PRESENT) == 0 && !key.isNoTouchRequired()) {
      return "the security key was not touched; its line does not say no-touch-required, so each"
          + " sign-in needs a touch: touch it when it asks";
    }
    if ((flags & USER_VERIFIED) == 0 && key.isVerifyRequired()) {
      return "the sign-in was not verified by PIN or fingerprint, which verify-required in its line"
          + " asks for: verify when the key asks";
    }
    return null;
  }

  private record Said(NamedFactory<Signature> factory, Refused refused) implements NamedFactory<Signature> {
    @Override
    public String getName() {
      return factory.getName();
    }

    @Override
    public Signature create() {
      return new Checked(factory.create(), refused);
    }
  }

  private static final class Checked implements Signature {
    private final Signature delegate;
    private final Refused refused;
    private PublicKey key;

    Checked(Signature delegate, Refused refused) {
      this.delegate = delegate;
      this.refused = refused;
    }

    @Override
    public String getAlgorithm() {
      return delegate.getAlgorithm();
    }

    @Override
    public void initVerifier(SessionContext session, PublicKey key) throws Exception {
      this.key = key;
      delegate.initVerifier(session, key);
    }

    @Override
    public void initSigner(SessionContext session, PrivateKey key) throws Exception {
      delegate.initSigner(session, key);
    }

    @Override
    public void update(SessionContext session, byte[] hash, int off, int len) throws Exception {
      delegate.update(session, hash, off, len);
    }

    @Override
    public byte[] sign(SessionContext session) throws Exception {
      return delegate.sign(session);
    }

    @Override
    public boolean verify(SessionContext session, byte[] sig) throws Exception {
      boolean ok = delegate.verify(session, sig);
      if (!ok && key instanceof SecurityKeyPublicKey<?> sk && session instanceof Session s) {
        String why = why(sk, flags(sig));
        if (why != null) refused.refused(s, key, why);
      }
      return ok;
    }

    /** The flags of the signature: after its key type and its own signature. */
    private static int flags(byte[] sig) {
      try {
        ByteArrayBuffer b = new ByteArrayBuffer(sig);
        b.getString();
        b.getBytes();
        return b.getUByte();
      } catch (RuntimeException e) {
        return USER_PRESENT | USER_VERIFIED; // not readable: refused for that, not for the flags
      }
    }
  }
}
