// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.sshd.common.config.keys.PublicKeyEntry;
import org.apache.sshd.common.file.virtualfs.VirtualFileSystemFactory;
import org.apache.sshd.common.keyprovider.KeyPairProvider;
import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import org.apache.sshd.server.session.ServerSession;
import org.apache.sshd.sftp.server.FileHandle;
import org.apache.sshd.sftp.server.SftpEventListener;
import org.apache.sshd.sftp.server.SftpSubsystemFactory;

/**
 * An in-process SSH server on loopback for the tests: nothing tested calls out. It signs in {@link
 * #USER} with {@link #PASSWORD} or the test keys in {@code src/test/resources/keys}, offers SFTP on
 * a folder, and runs a few made-up commands (no shell):
 *
 * <ul>
 *   <li>{@code echo TEXT}: TEXT and a line break on standard output, exit 0
 *   <li>{@code fail CODE TEXT}: TEXT on standard error, exit CODE
 *   <li>{@code sleep MILLIS}: waits, exit 0
 *   <li>{@code cat}: standard input to standard output
 *   <li>{@code big BYTES [err] [utf8]}: that many bytes of output ('x', or 'é' in UTF-8)
 *   <li>{@code whoami}: the user name
 * </ul>
 *
 * Every command received is counted in {@link #commands}, to prove nothing is sent twice.
 */
final class TestServer implements AutoCloseable {
  static final String USER = "alice";
  static final String PASSWORD = "s3cret-pw-9271";

  final SshServer server;
  final Path files;
  final List<String> commands = new CopyOnWriteArrayList<>();
  final AtomicInteger signIns = new AtomicInteger();
  private volatile KeyPair hostKey;

  /** The public keys (OpenSSH lines without comment) that sign in as {@link #USER}. */
  final Set<String> authorized = java.util.concurrent.ConcurrentHashMap.newKeySet();

  /** Lets this public key sign in, as a line in authorized_keys does; its comment is ignored. */
  void authorize(String publicKeyLine) {
    String[] p = publicKeyLine.strip().split("\\s+");
    authorized.add(p[0] + " " + p[1]);
  }

  /** Any user name signs in with the password (for tests that need many SSH connections). */
  volatile boolean anyUser;

  /** Each SFTP read waits this long first (a slow disk); 0: none. */
  volatile long slowReadsMillis;

  /** Writes past this offset of any file fail (a full disk); -1: none fail. */
  volatile long failWritesAfter = -1;

  TestServer(Path files) throws Exception {
    this(files, 0);
  }

  /** On this port (0: any free one). */
  TestServer(Path files, int port) throws Exception {
    JdkEd25519.register();
    this.files = files;
    hostKey = newHostKey();
    server = SshServer.setUpDefaultServer();
    server.setHost("127.0.0.1");
    server.setPort(port);
    server.setKeyPairProvider(session -> List.of(hostKey));
    server.setPasswordAuthenticator(
        (user, password, session) -> {
          boolean ok = (USER.equals(user) || anyUser) && PASSWORD.equals(password);
          if (ok) signedIn(session);
          return ok;
        });
    authorized.addAll(
        Set.of(publicKeyLine("ed25519"), publicKeyLine("ed25519-passphrase"), publicKeyLine("rsa-pem"), publicKeyLine("ecdsa")));
    server.setPublickeyAuthenticator(
        (user, key, session) -> {
          boolean ok = USER.equals(user) && authorized.contains(PublicKeyEntry.toString(key));
          if (ok) signedIn(session);
          return ok;
        });
    server.setKeyboardInteractiveAuthenticator(null);
    server.setCommandFactory((channel, command) -> new FakeCommand(command));
    SftpSubsystemFactory sftp = new SftpSubsystemFactory();
    sftp.addSftpEventListener(
        new SftpEventListener() {
          @Override
          public void reading(
              ServerSession session,
              String remoteHandle,
              FileHandle localHandle,
              long offset,
              byte[] data,
              int dataOffset,
              int dataLen)
              throws IOException {
            long slow = slowReadsMillis;
            if (slow > 0) {
              try {
                Thread.sleep(slow);
              } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
              }
            }
          }

          @Override
          public void writing(
              ServerSession session,
              String remoteHandle,
              FileHandle localHandle,
              long offset,
              byte[] data,
              int dataOffset,
              int dataLen)
              throws IOException {
            long after = failWritesAfter;
            if (after >= 0 && offset + dataLen > after) {
              throw new IOException("the test's disk is full");
            }
          }
        });
    server.setSubsystemFactories(List.of(sftp));
    server.setFileSystemFactory(new VirtualFileSystemFactory(files));
    server.start();
  }

  private final Set<Object> signedIn = java.util.Collections.newSetFromMap(new java.util.concurrent.ConcurrentHashMap<>());

  /** Counts each session once (a key is offered, then signed: the authenticator sees it twice). */
  private void signedIn(Object session) {
    if (signedIn.add(session)) signIns.incrementAndGet();
  }

  int port() {
    return server.getPort();
  }

  PublicKey hostKey() {
    return hostKey.getPublic();
  }

  String fingerprint() {
    return HostKeys.fingerprint(hostKey.getPublic());
  }

  /** The server shows another host key from its next connection on. */
  void changeHostKey() throws Exception {
    hostKey = newHostKey();
  }

  /** Ends every SSH connection to it: a drop, as a restarted server or a cut network does. */
  void dropAll() {
    server.getActiveSessions().forEach(s -> s.close(true));
  }

  int sessions() {
    return server.getActiveSessions().size();
  }

  static KeyPair newHostKey() throws Exception {
    return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
  }

  /** A test key file's text ({@link TestKeys}); NAME.pub is its public key line. */
  static String key(String name) {
    if (name.endsWith(".pub")) return publicKeyLine(name.substring(0, name.length() - 4)) + " test key\n";
    return TestKeys.text(name);
  }

  static String publicKeyLine(String name) {
    return TestKeys.publicLine(name);
  }

  /** A service for this server: the given sign-in, everything else as by default. */
  SshService service(String privateKey, String passphrase, String password) {
    return new SshService("127.0.0.1", port(), USER, privateKey, passphrase, password, false, null, false);
  }

  SshService withPassword() {
    return service(null, null, PASSWORD);
  }

  @Override
  public void close() throws IOException {
    server.stop(true);
  }

  static Path tempFolder(String name) throws IOException {
    return Files.createTempDirectory("ssh-test-" + name);
  }

  /** One made-up command, run on a thread of its own. */
  final class FakeCommand implements Command, Runnable {
    private final String line;
    private InputStream in;
    private OutputStream out;
    private OutputStream err;
    private ExitCallback exit;
    private volatile Thread thread;
    private String user;

    FakeCommand(String line) {
      this.line = line;
    }

    @Override
    public void setInputStream(InputStream in) {
      this.in = in;
    }

    @Override
    public void setOutputStream(OutputStream out) {
      this.out = out;
    }

    @Override
    public void setErrorStream(OutputStream err) {
      this.err = err;
    }

    @Override
    public void setExitCallback(ExitCallback callback) {
      this.exit = callback;
    }

    @Override
    public void start(ChannelSession channel, Environment env) {
      commands.add(line);
      user = channel.getSession().getUsername();
      thread = new Thread(this, "fake-command");
      thread.setDaemon(true);
      thread.start();
    }

    @Override
    public void destroy(ChannelSession channel) {
      Thread t = thread;
      if (t != null) t.interrupt();
    }

    @Override
    public void run() {
      int code = 0;
      try {
        String[] w = line.split(" ", 3);
        switch (w[0]) {
          case "echo" -> say(out, (line.length() > 5 ? line.substring(5) : "") + "\n");
          case "fail" -> {
            code = Integer.parseInt(w[1]);
            say(err, (w.length > 2 ? w[2] : "") + "\n");
          }
          case "sleep" -> Thread.sleep(Long.parseLong(w[1]));
          case "cat" -> in.transferTo(out);
          case "whoami" -> say(out, user + "\n");
          case "big" -> {
            long n = Long.parseLong(w[1]);
            String rest = w.length > 2 ? w[2] : "";
            OutputStream to = rest.contains("err") ? err : out;
            byte[] unit = rest.contains("utf8") ? "é".getBytes(StandardCharsets.UTF_8) : new byte[] {'x'};
            byte[] block = new byte[64 * 1024];
            for (int i = 0; i < block.length; i++) block[i] = unit[i % unit.length];
            for (long sent = 0; sent < n; ) {
              int k = (int) Math.min(block.length, n - sent);
              to.write(block, 0, k);
              sent += k;
            }
            to.flush();
          }
          default -> {
            code = 127;
            say(err, "unknown command: " + w[0] + "\n");
          }
        }
      } catch (InterruptedException e) {
        code = 130;
      } catch (IOException | RuntimeException e) {
        code = 1;
      }
      try {
        out.flush();
        err.flush();
      } catch (IOException e) {
        // the channel is gone
      }
      exit.onExit(code);
    }

    private static void say(OutputStream to, String text) throws IOException {
      to.write(text.getBytes(StandardCharsets.UTF_8));
      to.flush();
    }
  }
}
