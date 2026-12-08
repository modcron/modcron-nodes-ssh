// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.Attachment;
import com.modcron.node.ConnectionNeed;
import com.modcron.node.ControlAction;
import com.modcron.node.DraftView;
import com.modcron.node.Field;
import com.modcron.node.FieldKind;
import com.modcron.node.MemoryLease;
import com.modcron.node.Message;
import com.modcron.node.NodeError;
import com.modcron.node.NodeType;
import com.modcron.node.Overloaded;
import com.modcron.node.Problem;
import com.modcron.node.ServiceView;
import com.modcron.node.TriggerDisabled;
import com.modcron.node.TriggerHost;
import com.modcron.node.TriggerNode;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.CopyOption;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import org.apache.sshd.common.file.virtualfs.VirtualFileSystemFactory;
import org.apache.sshd.server.session.ServerSession;
import org.apache.sshd.sftp.common.SftpConstants;
import org.apache.sshd.sftp.server.FileHandle;
import org.apache.sshd.sftp.server.Handle;
import org.apache.sshd.sftp.server.SftpErrorStatusDataHandler;
import org.apache.sshd.sftp.server.SftpEventListener;
import org.apache.sshd.sftp.server.SftpFileSystemAccessor;
import org.apache.sshd.sftp.server.SftpSubsystemEnvironment;
import org.apache.sshd.sftp.server.SftpSubsystemFactory;
import org.apache.sshd.sftp.server.SftpSubsystemProxy;
import tools.jackson.databind.node.ObjectNode;

/**
 * Listens for SFTP uploads: each file a client writes and closes starts a flow, with the file as an
 * attachment. The folder clients see holds no files: they can upload, make folders and list
 * (empty), and nothing else.
 */
@NodeType(
    id = "sftp-in",
    name = "SFTP In",
    description =
        "Listens for SFTP uploads on a socket: each file a client writes and closes starts a flow,"
            + " with the file as an attachment and {path, name, size, user, keyFingerprint} as the"
            + " payload. Clients sign in with an allowed public key (or a password, if allowed). The"
            + " folder they see holds no files; reading and deleting are refused. A trigger has no"
            + " error output."
            + SftpIn.ACTIONS,
    category = "triggers",
    icon = "file-download",
    takesOutsideInput = true)
public class SftpIn implements TriggerNode<SftpIn.Config> {

  static final String ACTIONS =
      " Its action (in Operate, right-click the node): Rotate host key, a new SSH host key for this"
          + " node; clients that remembered the old one will refuse the new one until they forget it.";

  /** Uploads up to this size grow as they come; a larger one asks for the whole limit. */
  static final long SMALL = 1 << 20;

  /** How long a large upload waits for working memory before it is refused ("busy"). */
  static volatile java.time.Duration waitForMemory = java.time.Duration.ofSeconds(20);

  /** The most folders clients may make in a node's folder. */
  static final int MAX_FOLDERS = 1000;

  private final java.util.concurrent.atomic.AtomicInteger folders = new java.util.concurrent.atomic.AtomicInteger();

  /** The largest upload, in MiB, whatever Largest file says. */
  static final int MAX_FILE_MIB = 256;

  public record Config(
      @Field(
              label = "Socket",
              kind = FieldKind.SOCKET,
              protocol = "tcp",
              required = true,
              help = Listening.SOCKET_HELP)
          String socket,
      @Field(label = "Allowed public keys", kind = FieldKind.MULTILINE, help = Listening.KEYS_HELP)
          String allowedKeys,
      @Field(
              label = "Also allow a password",
              kind = FieldKind.BOOLEAN,
              defaultValue = "false",
              help = Listening.PASSWORD_SWITCH_HELP)
          Boolean alsoPassword,
      @Field(label = "User name", help = Listening.USER_HELP) String user,
      @Field(
              label = "Password",
              kind = FieldKind.SECRET,
              showWhen = "alsoPassword=true",
              help = Listening.PASSWORD_HELP)
          String password,
      @Field(label = "Most sessions", defaultValue = "4", help = Listening.SESSIONS_HELP) Integer mostSessions,
      @Field(
              label = "Largest file (MiB)",
              defaultValue = "16",
              help =
                  "The largest file a client may upload, 1 to 256 MiB; a larger one is refused to"
                      + " the client as it passes the limit (\"file too large\"). The file is held in"
                      + " working memory until the flow has it.")
          Integer largestFileMib) {}

  private volatile SshListener listener;

  /** Refused uploads, said in the node log: OpenSSH's sftp shows the client only "Failure". */
  private final RefusedUploads refusedUploads = new RefusedUploads();

  /**
   * Says refused uploads in the node log, at most one line every 10 s, with how many more were
   * refused since the last line. The client gets the same words in the SFTP status, but common
   * clients show only the status code.
   */
  static final class RefusedUploads {
    private long saidAt = Long.MIN_VALUE;
    private long more;

    /** The line to log now, or null when one was logged in the last 10 s. */
    synchronized String line(String from, String user, String file, String why) {
      long now = System.nanoTime();
      if (saidAt != Long.MIN_VALUE && now - saidAt < 10_000_000_000L) {
        more++;
        return null;
      }
      String l =
          "Refused the upload of "
              + file
              + " from "
              + from
              + " ("
              + user
              + "): "
              + why
              + (more > 0 ? "; " + more + " more refused since the last line" : "")
              + ".";
      saidAt = now;
      more = 0;
      return l;
    }
  }
  private volatile Path root;

  @Override
  public void start(TriggerHost<Config> host) throws Exception {
    hostForActions = host;
    if (host.simulating()) return; // a test run opens no listener
    Config c = host.config();
    long limit = (long) (c.largestFileMib() == null ? 16 : c.largestFileMib()) << 20;
    var options =
        Listening.options(host, c.socket(), c.allowedKeys(), c.alsoPassword(), c.user(), c.password(), c.mostSessions(), 1);
    root = Files.createTempDirectory("modcron-sftp-in");
    Path folder = root;
    listener =
        Listening.start(
            host,
            options,
            server -> {
              SftpSubsystemFactory sftp =
                  new SftpSubsystemFactory.Builder()
                      .withFileSystemAccessor(new Uploads(host, limit))
                      .withSftpErrorStatusDataHandler(WORDS)
                      .build();
              sftp.addSftpEventListener(CLOSES);
              server.setSubsystemFactories(List.of(sftp));
              server.setFileSystemFactory(new VirtualFileSystemFactory(folder));
            });
    host.log().info("Listening for SFTP uploads on " + c.socket() + ".");
  }

  @Override
  public void stop(TriggerHost<Config> host) {
    SshListener l = listener;
    listener = null;
    if (l != null) l.close();
    Path r = root;
    root = null;
    if (r != null) {
      try (var all = Files.walk(r)) {
        for (Path p : all.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
      } catch (IOException e) {
        // empty temporary folders; left to the system
      }
    }
  }

  /** Makes a new SSH host key for this node. */
  @ControlAction(
      value = "rotate-host-key",
      label = "Rotate host key",
      description =
          "Make a new SSH host key for this node, used from the next connection. Clients that"
              + " remembered the old one refuse the new one until they forget it.")
  public void rotateHostKey() {
    TriggerHost<Config> h = hostForActions;
    if (h != null) Listening.rotate(h, listener);
  }

  private volatile TriggerHost<Config> hostForActions;

  @Override
  public List<ConnectionNeed> connections(Config c, ServiceView services) {
    if (c.socket() == null || c.socket().isBlank()) return List.of();
    return SshListener.needs(c.socket(), Listening.sessions(c.mostSessions()), 1);
  }

  @Override
  public List<Problem> validate(Config c, DraftView draft) {
    List<Problem> problems = new ArrayList<>();
    Listening.check(
        c.socket(), c.allowedKeys(), c.alsoPassword(), c.user(), c.password(), c.mostSessions(), draft, "sftp-in", problems);
    if (c.largestFileMib() != null && (c.largestFileMib() < 1 || c.largestFileMib() > MAX_FILE_MIB)) {
      problems.add(Problem.error("largestFileMib", "Largest file is 1 to 256 MiB."));
    }
    return problems;
  }

  // ---- what clients may do

  /** An SFTP failure whose words go to the client as they are. */
  static final class Said extends IOException {
    private static final long serialVersionUID = 1L;
    final int status;

    Said(int status, String words) {
      super(words, null);
      this.status = status;
    }
  }

  /** Our own refusals reach the client in words; the library's in its usual ones. */
  static final SftpErrorStatusDataHandler WORDS =
      new SftpErrorStatusDataHandler() {
        @Override
        public int resolveSubStatus(SftpSubsystemEnvironment s, int id, Throwable e, int cmd, Object... args) {
          if (e instanceof Said said) return said.status;
          return SftpErrorStatusDataHandler.super.resolveSubStatus(s, id, e, cmd, args);
        }

        @Override
        public String resolveErrorMessage(
            SftpSubsystemEnvironment s, int id, Throwable e, int subStatus, int cmd, Object... args) {
          if (e instanceof Said || e instanceof AccessDeniedException) return e.getMessage();
          return SftpErrorStatusDataHandler.super.resolveErrorMessage(s, id, e, subStatus, cmd, args);
        }
      };

  /** Marks an upload whose client closed it: only such a file starts a flow. */
  static final SftpEventListener CLOSES =
      new SftpEventListener() {
        @Override
        public void closing(ServerSession session, String remoteHandle, Handle localHandle) {
          if (localHandle instanceof FileHandle f && f.getFileChannel() instanceof Upload u) u.closedByClient = true;
        }
      };

  /** What the subsystem does with the folder: uploads into memory, the rest virtual or refused. */
  final class Uploads implements SftpFileSystemAccessor {
    private final TriggerHost<Config> host;
    private final long limit;

    Uploads(TriggerHost<Config> host, long limit) {
      this.host = host;
      this.limit = limit;
    }

    @Override
    public SeekableByteChannel openFile(
        SftpSubsystemProxy subsystem,
        FileHandle fileHandle,
        Path file,
        String handle,
        Set<? extends OpenOption> options,
        FileAttribute<?>... attrs)
        throws IOException {
      boolean write =
          options.contains(StandardOpenOption.WRITE)
              || options.contains(StandardOpenOption.APPEND)
              || options.contains(StandardOpenOption.CREATE)
              || options.contains(StandardOpenOption.CREATE_NEW);
      if (!write) throw new AccessDeniedException("Files cannot be read here: this folder takes uploads only.");
      return new Upload(host, limit, subsystem.getServerSession(), file);
    }

    @Override
    public void closeFile(
        SftpSubsystemProxy subsystem,
        FileHandle fileHandle,
        Path file,
        String handle,
        java.nio.channels.Channel channel,
        Set<? extends OpenOption> options)
        throws IOException {
      if (channel instanceof Upload u) {
        u.finish();
        return;
      }
      SftpFileSystemAccessor.super.closeFile(subsystem, fileHandle, file, handle, channel, options);
    }

    /**
     * Folders are kept, empty, in the node's own temporary folder, so tools that make one before
     * uploading, and then list it, work; at most {@value #MAX_FOLDERS}, and gone when the node stops.
     */
    @Override
    public void createDirectory(SftpSubsystemProxy subsystem, Path path) throws IOException {
      if (folders.incrementAndGet() > MAX_FOLDERS) {
        folders.decrementAndGet();
        throw new Said(SftpConstants.SSH_FX_FAILURE, "too many folders: " + MAX_FOLDERS + " at most");
      }
      Files.createDirectory(path);
    }

    @Override
    public void renameFile(SftpSubsystemProxy subsystem, Path oldPath, Path newPath, Collection<CopyOption> opts) {
      // the file has started its flow already: nothing to rename
    }

    @Override
    public void removeFile(SftpSubsystemProxy subsystem, Path path, boolean isDirectory) throws IOException {
      throw new AccessDeniedException("Nothing can be deleted here: this folder takes uploads only.");
    }
  }

  /**
   * One upload, held in working memory up to the limit; it starts a flow when the client closes it,
   * and is dropped if the session ends first.
   */
  final class Upload implements SeekableByteChannel {
    private final TriggerHost<Config> host;
    private final long limit;
    private final ServerSession session;
    private final Path file;
    private MemoryLease lease;
    private byte[] bytes = new byte[0];
    private long size;
    private long position;
    private boolean open = true;
    private boolean refused;
    volatile boolean closedByClient;

    Upload(TriggerHost<Config> host, long limit, ServerSession session, Path file) {
      this.host = host;
      this.limit = limit;
      this.session = session;
      this.file = file;
    }

    @Override
    public synchronized int write(ByteBuffer src) throws IOException {
      if (!open) throw new ClosedChannelException();
      if (refused) throw new Said(SftpConstants.SSH_FX_FAILURE, "this upload was refused already");
      int n = src.remaining();
      long end = position + n;
      if (end > limit) {
        drop();
        throw refuse("file too large: " + (limit >> 20) + " MiB at most");
      }
      if (end > bytes.length) grow(end);
      src.get(bytes, (int) position, n);
      position = end;
      size = Math.max(size, end);
      return n;
    }

    /**
     * Room for the file up to {@code end}, asked for from the server's working memory first. A
     * small file grows as it comes; past {@value #SMALL} bytes the whole limit is asked for at once,
     * waiting up to {@code waitForMemory} for room, so two large uploads at once take turns rather
     * than each holding half and both being refused.
     */
    private void grow(long end) throws IOException {
      long want = end <= SMALL ? Math.min(SMALL, Math.max(end, 64 * 1024L)) : limit;
      if (want <= bytes.length) want = Math.min(limit, Math.max(end, (long) bytes.length * 2));
      try {
        if (want > SMALL && (lease == null || lease.bytes() < limit)) {
          // the small lease is given back first: two uploads waiting while each holds some
          // would wait for each other
          if (lease != null) {
            lease.close();
            lease = null;
          }
          lease = host.memory().reserve(limit + 16, waitForMemory);
          want = limit;
        } else if (lease == null) {
          lease = host.memory().reserve(want + 16);
        } else if (want > lease.bytes()) {
          lease.grow(want - bytes.length);
        }
      } catch (Overloaded e) {
        drop();
        throw refuse(noMemory());
      }
      bytes = java.util.Arrays.copyOf(bytes, (int) want);
    }

    /** The client closed the file: it starts a flow, or the close is refused in words. */
    synchronized void finish() throws IOException {
      if (!open) return;
      open = false;
      if (!closedByClient || refused) {
        drop(); // the session ended mid-upload, or a write was refused: no flow for half a file
        return;
      }
      String path = file.toString();
      String name = file.getFileName() == null ? "upload" : file.getFileName().toString();
      byte[] content;
      if (size == bytes.length) {
        content = bytes;
      } else {
        // the attachment is exactly the file: a copy, counted before it is made
        try {
          if (lease == null) lease = host.memory().reserve(size + 16, waitForMemory);
          else lease.grow(size + 16);
        } catch (Overloaded e) {
          drop();
          throw refuse(noMemory());
        }
        content = java.util.Arrays.copyOf(bytes, (int) size);
      }
      try {
        if (lease == null) lease = host.memory().reserve(16); // an empty file: its attachment's own
      } catch (Overloaded e) {
        drop();
        throw refuse(noMemory());
      }
      bytes = null;
      ObjectNode p = host.json().objectNode();
      p.put("path", path.startsWith("/") ? path : "/" + path);
      p.put("name", name);
      p.put("size", size);
      p.put("user", SshListener.user(session));
      String fp = SshListener.keyFingerprint(session);
      if (fp == null) p.putNull("keyFingerprint");
      else p.put("keyFingerprint", fp);
      Message m = host.newMessage(p);
      Attachment a = lease.attachment(name, Sftp.contentType(name), content);
      try {
        host.emit("out", m.withAttachment(a));
      } catch (TriggerDisabled e) { // Overloaded too: the flow is busy
        throw refuse("busy, try again: the flow cannot take this file now");
      } finally {
        lease.close();
        lease = null;
      }
    }

    /** The words for no room in the server's working memory, with the size it asked room for. */
    private String noMemory() {
      return "busy, try again shortly: the server is short of working memory for a file of up to "
          + (limit >> 20)
          + " MiB";
    }

    /** A refusal in words: to the client in the SFTP status, and in the node log. */
    private Said refuse(String words) {
      String line =
          refusedUploads.line(
              SshListener.address(session),
              SshListener.safe(SshListener.user(session)),
              "'" + SshListener.safe(file.toString()) + "'",
              words);
      if (line != null) SshConnections.safely(() -> host.log().warn(line));
      return new Said(SftpConstants.SSH_FX_FAILURE, words);
    }

    private void drop() {
      refused = true;
      bytes = new byte[0];
      size = 0;
      if (lease != null) {
        lease.close();
        lease = null;
      }
    }

    @Override
    public int read(ByteBuffer dst) throws IOException {
      throw new AccessDeniedException("Files cannot be read here: this folder takes uploads only.");
    }

    @Override
    public synchronized long position() {
      return position;
    }

    @Override
    public synchronized SeekableByteChannel position(long newPosition) throws IOException {
      if (newPosition < 0) throw new IllegalArgumentException("A position is 0 or more");
      position = newPosition;
      return this;
    }

    @Override
    public synchronized long size() {
      return size;
    }

    @Override
    public synchronized SeekableByteChannel truncate(long s) {
      if (s < size) size = s;
      if (position > s) position = s;
      return this;
    }

    @Override
    public synchronized boolean isOpen() {
      return open;
    }

    @Override
    public void close() throws IOException {
      finish();
    }
  }
}
