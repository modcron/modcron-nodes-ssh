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

  /** How long an upload's next step waits for working memory before it is refused ("busy"). */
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
                      + " the server's working memory until the flow has it, with its one copy: a"
                      + " server holds a file of up to about its working memory when it is the only"
                      + " upload, about half of it while others are held (16 MiB and 8 MiB on a 128 MB"
                      + " server), and refuses a larger one in words. While a large upload waits its"
                      + " turn, the server's working-memory refusal count rises (about one per second"
                      + " of waiting): that is the wait, not a fault.")
          Integer largestFileMib) {}

  private volatile SshListener listener;

  /**
   * The words for an upload with no room in working memory. When the file and its one copy
   * ({@code needed}) are past the server's working memory and still had no room, it is too large
   * for this server now; else (other uploads held the room) busy.
   */
  static String noMemory(long share, long needed) {
    if (share > 0 && needed + HeldBytes.CHUNK > share) {
      return "too large for this server now: "
          + holds(share)
          + "; try again when it is quieter, or send a smaller file";
    }
    return "busy, try again shortly: the server is short of working memory for this file now";
  }

  /** What the server's working memory holds: one file alone, or while others are held. */
  static String holds(long share) {
    return "its working memory ("
        + mib(share)
        + ") holds a file of up to about "
        + mib(share)
        + " when it is the only upload, about "
        + mib(share / 2)
        + " while others are held";
  }

  static String mib(long bytes) {
    long m = bytes >> 20;
    return m > 0 ? m + " MiB" : (bytes >> 10) + " KiB";
  }

  /** Refused uploads, said in the node log: OpenSSH's sftp shows the client only "Failure". */
  private final RefusedUploads refusedUploads = new RefusedUploads();

  /**
   * Says refused uploads in the node log, at most one line every 10 s, with how many more were
   * refused since the last line. The client gets the same words in the SFTP status, but common
   * clients show only the status code. Refusals counted in a window are said when it ends, and at
   * the node's stop.
   */
  static final class RefusedUploads {
    static final long WINDOW_NANOS = 10_000_000_000L;
    private long saidAt = Long.MIN_VALUE;
    private long more;
    private Thread later;

    /** The line to log now, or null when one was logged in the last 10 s (it is counted). */
    synchronized String line(String from, String user, String file, String why) {
      long now = System.nanoTime();
      if (saidAt != Long.MIN_VALUE && now - saidAt < WINDOW_NANOS) {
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

    /** The count of the window that ended, or null if nothing was refused in it. */
    synchronized String counted() {
      if (more == 0) return null;
      String l = "Refused " + more + " more upload" + (more == 1 ? "" : "s") + " in the 10 s after the last line.";
      more = 0;
      return l;
    }

    /** After a counted refusal: its count is said when the window ends (once per window). */
    synchronized void sayLater(java.util.function.Consumer<String> log) {
      if (later != null) return;
      long left = Math.max(0, saidAt + WINDOW_NANOS - System.nanoTime());
      later =
          Thread.ofVirtual()
              .name("sftp-in-refusals")
              .start(
                  () -> {
                    try {
                      Thread.sleep(java.time.Duration.ofNanos(left));
                    } catch (InterruptedException e) {
                      return; // the node stopped: close() says it
                    }
                    synchronized (this) {
                      later = null;
                    }
                    String l = counted();
                    if (l != null) log.accept(l);
                  });
    }

    /** The node stops: a count not yet said is said now. */
    void close(java.util.function.Consumer<String> log) {
      Thread t;
      synchronized (this) {
        t = later;
        later = null;
      }
      if (t != null) t.interrupt();
      String l = counted();
      if (l != null) log.accept(l);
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
    long share = host.memory().share();
    if (share > 0 && 2 * limit > share) {
      host.log()
          .warn(
              "Largest file is "
                  + mib(limit)
                  + ", and "
                  + holds(share)
                  + " (the file and its one copy): a larger upload is taken when the server has"
                  + " room, and refused in words when it has not.");
    }
    root = Files.createTempDirectory("modcron-sftp-in");
    Path folder = root;
    listener =
        Listening.start(
            host,
            options,
            server -> {
              // a write request fits the small channel window (SshListener.CHANNEL_WINDOW): MINA
              // takes the window back only once a whole request is handled, and OpenSSH's sftp
              // sends requests as large as the server says it takes (256 KiB by MINA's default)
              org.apache.sshd.sftp.SftpModuleProperties.MAX_WRITEDATA_PACKET_LENGTH.set(server, 32 * 1024);
              org.apache.sshd.sftp.SftpModuleProperties.MAX_READDATA_PACKET_LENGTH.set(server, 32 * 1024);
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
    refusedUploads.close(line -> SshConnections.safely(() -> host.log().warn(line)));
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
    } else {
      Capacity.check(
          problems, draft, "largestFileMib", "Largest file",
          (long) (c.largestFileMib() == null ? 16 : c.largestFileMib()) << 20);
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
   * One upload, held in working memory up to the limit, each step counted before it is held
   * ({@link HeldBytes}); it starts a flow when the client closes it, and is dropped if the session
   * ends first.
   */
  final class Upload implements SeekableByteChannel {
    private final TriggerHost<Config> host;
    private final long limit;
    private final ServerSession session;
    private final Path file;
    private final HeldBytes held;
    private long position;
    private boolean open = true;
    private boolean refused;
    volatile boolean closedByClient;

    Upload(TriggerHost<Config> host, long limit, ServerSession session, Path file) {
      this.host = host;
      this.limit = limit;
      this.session = session;
      this.file = file;
      this.held = new HeldBytes(host.memory(), waitForMemory);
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
      try {
        held.write(position, src);
      } catch (Overloaded e) {
        boolean gaveWay = held.gaveWay();
        long had = held.size();
        drop();
        throw refuse(noMemory(host.memory().share(), gaveWay ? 0 : 2 * Math.max(had, end)));
      }
      position = end;
      return n;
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
      long size = held.size();
      HeldBytes.Whole whole;
      try {
        // the attachment is exactly the file: one array, counted before it is made
        whole = held.toArray();
      } catch (Overloaded e) {
        boolean gaveWay = held.gaveWay();
        drop();
        throw refuse(noMemory(host.memory().share(), gaveWay ? 0 : 2 * size));
      }
      try {
        ObjectNode p = host.json().objectNode();
        p.put("path", path.startsWith("/") ? path : "/" + path);
        p.put("name", name);
        p.put("size", size);
        p.put("user", SshListener.user(session));
        String fp = SshListener.keyFingerprint(session);
        if (fp == null) p.putNull("keyFingerprint");
        else p.put("keyFingerprint", fp);
        Message m = host.newMessage(p);
        Attachment a = whole.lease().attachment(name, Sftp.contentType(name), whole.bytes());
        host.emit("out", m.withAttachment(a));
      } catch (TriggerDisabled e) { // Overloaded too: the flow is busy
        throw refuse("busy, try again: the flow cannot take this file now");
      } finally {
        held.close();
      }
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
      else refusedUploads.sayLater(l -> SshConnections.safely(() -> host.log().warn(l)));
      return new Said(SftpConstants.SSH_FX_FAILURE, words);
    }

    private void drop() {
      refused = true;
      held.close();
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
      return held.size();
    }

    @Override
    public synchronized SeekableByteChannel truncate(long s) {
      held.truncate(s);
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
