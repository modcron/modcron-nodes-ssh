// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.interfaces.EdECKey;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.EdECPublicKey;
import java.security.spec.KeySpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Optional;
import org.apache.sshd.common.config.keys.PrivateKeyEntryDecoder;
import org.apache.sshd.common.config.keys.PublicKeyEntryDecoder;
import org.apache.sshd.common.signature.Signature;
import org.apache.sshd.common.util.ValidateUtils;
import org.apache.sshd.common.util.buffer.Buffer;
import org.apache.sshd.common.util.security.AbstractSecurityProviderRegistrar;
import org.apache.sshd.common.util.security.SecurityUtils;
import org.apache.sshd.common.util.security.eddsa.generic.EdDSASupport;
import org.apache.sshd.common.util.security.eddsa.generic.EdDSAUtils;
import org.apache.sshd.common.util.security.eddsa.generic.GenericEd25519PublicKeyDecoder;
import org.apache.sshd.common.util.security.eddsa.generic.GenericOpenSSHEd25519PrivateKeyEntryDecoder;
import org.apache.sshd.common.util.security.eddsa.generic.GenericSignatureEd25519;

/**
 * Ed25519 keys (ssh-ed25519) from the JDK's own EdDSA (the SunEC provider), so the plugin needs
 * no extra crypto provider. MINA SSHD finds Ed25519 only through a provider registrar; this one
 * hands it the JDK's key factory, key generator and signature. Registered once per plugin class
 * loader, before the first SSH client is made ({@link #register()}).
 */
final class JdkEd25519 {
  private JdkEd25519() {}

  private static volatile boolean registered;

  /** Makes ssh-ed25519 keys and signatures available to MINA SSHD in this class loader. */
  static void register() {
    if (registered) return;
    synchronized (JdkEd25519.class) {
      if (registered) return;
      // MINA SSHD finds its default registrars through the thread's context class loader first:
      // it must be this plugin's, or it may meet another copy of the library
      Thread t = Thread.currentThread();
      ClassLoader before = t.getContextClassLoader();
      t.setContextClassLoader(JdkEd25519.class.getClassLoader());
      try {
        if (!SecurityUtils.isEDDSACurveSupported()) {
          SecurityUtils.registerSecurityProvider(new Registrar());
        }
      } finally {
        t.setContextClassLoader(before);
      }
      registered = true;
    }
  }

  /** The SunEC provider, offered to MINA SSHD for EdDSA only. */
  static final class Registrar extends AbstractSecurityProviderRegistrar {
    Registrar() {
      super("JdkEdDSA");
    }

    @Override
    public String getProviderName() {
      return "SunEC";
    }

    @Override
    public boolean isNamedProviderUsed() {
      return false;
    }

    @Override
    public Provider getSecurityProvider() {
      return Security.getProvider(getProviderName());
    }

    @Override
    public boolean isSupported() {
      return getSecurityProvider() != null;
    }

    @Override
    public String getDefaultSecurityEntitySupportValue(Class<?> entityType) {
      // sorted: MINA looks the name up with a binary search
      if (entityType == java.security.Signature.class) return "EdDSA,Ed25519";
      if (entityType == KeyFactory.class) return "EdDSA,Ed25519";
      if (entityType == KeyPairGenerator.class) return "EdDSA,Ed25519";
      return "";
    }

    @Override
    public Optional<EdDSASupport<?, ?>> getEdDSASupport() {
      return isSupported() ? Optional.of(new Support()) : Optional.empty();
    }
  }

  /** MINA SSHD's EdDSA support on the JDK's EdEC key classes. */
  static final class Support implements EdDSASupport<EdECPublicKey, EdECPrivateKey> {
    @Override
    public PublicKeyEntryDecoder<EdECPublicKey, EdECPrivateKey> getEDDSAPublicKeyEntryDecoder() {
      return new GenericEd25519PublicKeyDecoder<>(EdECPublicKey.class, EdECPrivateKey.class, this);
    }

    @Override
    public PrivateKeyEntryDecoder<EdECPublicKey, EdECPrivateKey>
        getOpenSSHEDDSAPrivateKeyEntryDecoder() {
      return new GenericOpenSSHEd25519PrivateKeyEntryDecoder<>(
          EdECPublicKey.class, EdECPrivateKey.class, this);
    }

    @Override
    public Signature getEDDSASigner() {
      return new GenericSignatureEd25519(SecurityUtils.ED25519);
    }

    @Override
    public int getEDDSAKeySize(Key key) {
      return key instanceof EdECKey ? KEY_SIZE : -1;
    }

    @Override
    public Class<EdECPublicKey> getEDDSAPublicKeyType() {
      return EdECPublicKey.class;
    }

    @Override
    public Class<EdECPrivateKey> getEDDSAPrivateKeyType() {
      return EdECPrivateKey.class;
    }

    @Override
    public boolean compareEDDSAPPublicKeys(PublicKey k1, PublicKey k2) {
      return k1 instanceof EdECPublicKey
          && k2 instanceof EdECPublicKey
          && java.util.Arrays.equals(k1.getEncoded(), k2.getEncoded());
    }

    @Override
    public boolean compareEDDSAPrivateKeys(PrivateKey k1, PrivateKey k2) {
      return k1 instanceof EdECPrivateKey
          && k2 instanceof EdECPrivateKey
          && java.security.MessageDigest.isEqual(k1.getEncoded(), k2.getEncoded());
    }

    /**
     * The JDK offers no way from an Ed25519 private key to its public key but key generation: a
     * generator given the private key's seed as its randomness makes exactly that pair.
     */
    @Override
    public EdECPublicKey recoverEDDSAPublicKey(PrivateKey key) throws GeneralSecurityException {
      if (!(key instanceof EdECPrivateKey k)) {
        throw new InvalidKeyException("Not an Ed25519 private key");
      }
      byte[] seed =
          k.getBytes().orElseThrow(() -> new InvalidKeyException("The Ed25519 key has no seed"));
      KeyPairGenerator g = KeyPairGenerator.getInstance("Ed25519");
      g.initialize(NamedParameterSpec.ED25519, new Seeded(seed));
      return (EdECPublicKey) g.generateKeyPair().getPublic();
    }

    @Override
    public EdECPublicKey generateEDDSAPublicKey(byte[] seed) throws GeneralSecurityException {
      return (EdECPublicKey)
          KeyFactory.getInstance("Ed25519").generatePublic(EdDSAUtils.createPublicKeySpec(seed));
    }

    @Override
    public EdECPrivateKey generateEDDSAPrivateKey(byte[] seed)
        throws GeneralSecurityException, IOException {
      return (EdECPrivateKey)
          KeyFactory.getInstance("Ed25519").generatePrivate(EdDSAUtils.createPrivateKeySpec(seed));
    }

    @Override
    public <B extends Buffer> B putRawEDDSAPublicKey(B buffer, PublicKey key) {
      EdECPublicKey k =
          ValidateUtils.checkInstanceOf(key, EdECPublicKey.class, "Not an Ed25519 public key");
      try {
        buffer.putBytes(EdDSAUtils.getBytes(k));
      } catch (InvalidKeyException e) {
        throw new IllegalArgumentException(e.getMessage(), e);
      }
      return buffer;
    }

    @Override
    public <B extends Buffer> B putEDDSAKeyPair(B buffer, PublicKey pubKey, PrivateKey prvKey) {
      throw new UnsupportedOperationException("Writing Ed25519 key pairs is not needed here");
    }

    @Override
    public KeySpec createPublicKeySpec(EdECPublicKey publicKey) {
      return new X509EncodedKeySpec(publicKey.getEncoded());
    }

    @Override
    public KeySpec createPrivateKeySpec(EdECPrivateKey privateKey) {
      return new PKCS8EncodedKeySpec(privateKey.getEncoded());
    }

    @Override
    public byte[] getPublicKeyData(EdECPublicKey publicKey) {
      try {
        return publicKey == null ? null : EdDSAUtils.getBytes(publicKey);
      } catch (InvalidKeyException e) {
        throw new IllegalArgumentException(e.getMessage(), e);
      }
    }

    @Override
    public byte[] getPrivateKeyData(EdECPrivateKey privateKey) throws IOException {
      try {
        return EdDSAUtils.getBytes(privateKey);
      } catch (InvalidKeyException e) {
        throw new IOException(e.getMessage(), e);
      }
    }

    @Override
    public String getKeyFactoryAlgorithm() {
      return SecurityUtils.ED25519;
    }
  }

  /** Randomness that is exactly the given seed: for recovering a public key. */
  private static final class Seeded extends SecureRandom {
    private static final long serialVersionUID = 1L;
    private final byte[] seed;

    Seeded(byte[] seed) {
      this.seed = seed.clone();
    }

    @Override
    public void nextBytes(byte[] bytes) {
      System.arraycopy(seed, 0, bytes, 0, Math.min(seed.length, bytes.length));
    }
  }
}
