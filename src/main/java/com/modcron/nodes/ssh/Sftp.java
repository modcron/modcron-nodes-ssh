// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.Attachment;
import com.modcron.node.ConnectionNeed;
import com.modcron.node.ActionLevel;
import com.modcron.node.ControlAction;
import com.modcron.node.DraftView;
import com.modcron.node.Field;
import com.modcron.node.FieldKind;
import com.modcron.node.MemoryEstimate;
import com.modcron.node.MemoryLease;
import com.modcron.node.Message;
import com.modcron.node.NodeError;
import com.modcron.node.NodeHost;
import com.modcron.node.NodeType;
import com.modcron.node.Outputs;
import com.modcron.node.Path;
import com.modcron.node.ProcessNode;
import com.modcron.node.Problem;
import com.modcron.node.ServiceView;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.file.FileSystems;
import java.nio.file.PathMatcher;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.sftp.client.SftpClient;
import org.apache.sshd.sftp.client.SftpClientFactory;
import org.apache.sshd.sftp.client.extensions.openssh.OpenSSHPosixRenameExtension;
import org.apache.sshd.sftp.common.SftpConstants;
import org.apache.sshd.sftp.common.SftpException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Moves files to and from an SSH server with SFTP: read a file into an attachment, write one,
 * list a folder, delete, rename, and make folders. One operation per message.
 */
@NodeType(
    id = "sftp",
    name = "SFTP",
    description =
        "Reads, writes, lists, deletes, renames and makes files and folders on an SSH server with"
            + " SFTP."
            + SshCommand.ACTIONS,
    category = "ssh",
    icon = "file-upload",
    // a test run (simulate) sends nothing to the server: it says what would run or move
    simulateSafe = true)
public class Sftp implements ProcessNode<Sftp.Config> {

  /** The largest file read, in MiB, whatever the size limit says. */
  static final int MAX_READ_MIB = 256;

  /** The most entries a list gives; a folder with more is refused. */
  static final int MAX_ENTRIES = 10_000;

  static final int MAX_SECONDS = 3600;

  /** Bytes moved per SFTP request. */
  static final int CHUNK = 32 * 1024;

  public record Config(
      @Field(
              label = "Service",
              kind = FieldKind.SERVICE,
              serviceType = "ssh",
              required = true,
              help = "The SSH server, and how to sign in.")
          String service,
      @Field(
              label = "Operation",
              kind = FieldKind.SELECT,
              options = {"read", "write", "list", "delete", "rename", "mkdir"},
              defaultValue = "\"read\"",
              help =
                  "read: a file into an attachment. write: the message's text or an attachment"
                      + " into a file. list: a folder's entries. delete: a file or an empty"
                      + " folder. rename: a file or folder to To. mkdir: a folder.")
          String operation,
      @Field(
              label = "Path",
              templates = true,
              required = true,
              help =
                  "The file or folder on the server, such as /srv/in/report.csv; a relative path"
                      + " starts in the account's home folder. {{path}} puts in a value from the"
                      + " message, such as /srv/in/{{payload.name}}: then the message decides"
                      + " which file is touched.")
          String path,
      @Field(
              label = "To",
              templates = true,
              showWhen = "operation=rename",
              help =
                  "The new path. Refused if something is there already. {{path}} puts in a value"
                      + " from the message.")
          String to,
      @Field(
              label = "Attachment",
              showWhen = "operation=read|write",
              help =
                  "read: the name of the attachment the file is put into; empty: the file's own"
                      + " name. write: the attachment to write; empty: the text at Content is"
                      + " written instead.")
          String attachment,
      @Field(
              label = "Content",
              kind = FieldKind.PATH,
              defaultValue = "\"payload\"",
              showWhen = "operation=write",
              help =
                  "When no Attachment is named: the path in the message whose value is written,"
                      + " text as it is (in the Encoding), anything else as its JSON text.")
          String content,
      @Field(
              label = "Encoding",
              defaultValue = "\"UTF-8\"",
              showWhen = "operation=write",
              help = "The character set the text at Content is written in.")
          String encoding,
      @Field(
              label = "Mode",
              kind = FieldKind.SELECT,
              options = {"replace", "create-new", "append"},
              defaultValue = "\"replace\"",
              showWhen = "operation=write",
              help =
                  "replace: written to a temporary name beside the file, then renamed over it, so"
                      + " a failed write leaves the old file as it was (on a server without"
                      + " OpenSSH's posix-rename the old file is removed just before the rename)."
                      + " create-new: refused if the file exists. append: added to the end; a"
                      + " failed append may leave part of it written.")
          String mode,
      @Field(
              label = "Size limit (MiB)",
              defaultValue = "16",
              showWhen = "operation=read",
              help =
                  "The largest file read, 1 to 256 MiB. A larger file is refused before anything"
                      + " is read. The node reserves working memory for the file first.")
          Integer sizeLimitMib,
      @Field(
              label = "Pattern",
              showWhen = "operation=list",
              help = "Optional. Only names matching this glob, such as *.csv or report-??.txt.")
          String pattern,
      @Field(
              label = "Missing is fine",
              kind = FieldKind.BOOLEAN,
              defaultValue = "false",
              showWhen = "operation=delete|rename",
              help =
                  "Off: a Path that is not there is an error. On: it is an ordinary result"
                      + " (deleted or renamed false).")
          Boolean missingIsFine,
      @Field(
              label = "Parents",
              kind = FieldKind.BOOLEAN,
              defaultValue = "false",
              showWhen = "operation=mkdir",
              help =
                  "On: makes the folders on the way too, and a folder that is there already is"
                      + " fine (as mkdir -p). Off: the folder above must exist, and the folder must"
                      + " not.")
          Boolean parents,
      @Field(
              label = "Time limit (seconds)",
              defaultValue = "120",
              help =
                  "How long the operation may take, 1 to 3600 seconds. When it passes, its SFTP"
                      + " channel is closed and the message goes to the error output.")
          Integer timeLimitSeconds,
      @Field(
              label = "Result path",
              kind = FieldKind.PATH,
              defaultValue = "\"payload\"",
              help = "Where the result goes in the message.")
          String resultPath) {}

  private volatile SshNodes.Held held;

  @Override
  public void start(NodeHost<Config> host) throws NodeError {
    held = SshNodes.Held.start(host, host.config().service());
  }

  @Override
  public void stop(NodeHost<Config> host) {
    SshNodes.Held h = held;
    held = null;
    if (h != null) h.close();
  }

  /** Forgets the SSH server's remembered host key in this namespace; the next connect remembers anew. */
  @ControlAction(
      value = "forget-host-key",
      level = ActionLevel.CREDENTIAL_UPKEEP,
      label = "Forget host key",
      description =
          "Forget the host key remembered for this node's SSH server in this namespace. Use it"
              + " after the server's key was changed on purpose; the key it shows at the next"
              + " connect is remembered.")
  public void forgetHostKey() {
    SshNodes.Held h = held;
    if (h != null) h.forgetHostKey();
  }

  /** Generates an Ed25519 sign-in key for the node's service; refused if it has one. */
  @ControlAction(
      value = "generate-key",
      level = ActionLevel.CREDENTIAL_UPKEEP,
      label = "Generate key",
      description =
          "Generate an Ed25519 sign-in key for this node's SSH service (refused if it has one) and"
              + " write its public key to the node log, to add to the server's authorized_keys.")
  public void generateKey() {
    SshNodes.Held h = held;
    if (h != null) h.generateKey(false);
  }

  /** Replaces the generated key of the node's service with a new one. */
  @ControlAction(
      value = "replace-key",
      level = ActionLevel.CREDENTIAL_UPKEEP,
      label = "Replace key",
      description =
          "Replace the generated key of this node's SSH service with a new one and write its"
              + " public key to the node log. The old key no longer signs in from the next SSH"
              + " connection; remove it from the server's authorized_keys.")
  public void replaceKey() {
    SshNodes.Held h = held;
    if (h != null) h.generateKey(true);
  }

  /** Writes the public key of the service's generated key to the node log. */
  @ControlAction(
      value = "show-public-key",
      label = "Show public key",
      description = "Write the public key of this node's SSH service's generated key to the node log.")
  public void showPublicKey() {
    SshNodes.Held h = held;
    if (h != null) h.showPublicKey();
  }

  @Override
  public List<ConnectionNeed> connections(Config c, ServiceView services) {
    return SshNodes.needs(services, c.service());
  }

  @Override
  public Outputs onMessage(Message in, NodeHost<Config> host) throws NodeError {
    Config c = host.config();
    SshNodes.Held h = held;
    if (h == null) throw new NodeError("The node is not running.");
    String op = blank(c.operation()) ? "read" : c.operation().strip();
    String path = render("Path", c.path(), in);
    String to = op.equals("rename") ? render("To", c.to(), in) : null;
    String resultPath = blank(c.resultPath()) ? "payload" : c.resultPath();
    if (h.simulated) return simulated(in, host, h, op, path, to, resultPath);
    int seconds = c.timeLimitSeconds() == null ? 120 : c.timeLimitSeconds();
    ClientSession session = h.session();
    SftpClient sftp;
    try {
      sftp = SftpClientFactory.instance().createSftpClient(session);
    } catch (IOException e) {
      // the connection broke before anything was asked: made again once
      session = h.reconnect(session);
      try {
        sftp = SftpClientFactory.instance().createSftpClient(session);
      } catch (IOException again) {
        throw new NodeError(
            "Could not start SFTP on " + h.settings.server() + ": " + sftpWords(again), again);
      }
    }
    Watchdog dog = Watchdog.start(sftp, seconds);
    try {
      Message out =
          switch (op) {
            case "read" -> read(sftp, c, in, host, path, resultPath);
            case "write" -> write(sftp, c, in, host, path, resultPath);
            case "list" -> list(sftp, c, in, host, path, resultPath);
            case "delete" -> delete(sftp, c, in, host, path, resultPath);
            case "rename" -> rename(sftp, c, in, host, path, to, resultPath);
            case "mkdir" -> mkdir(sftp, c, in, host, path, resultPath);
            default -> throw new NodeError("Unknown operation: " + op);
          };
      return Outputs.to("out", out);
    } catch (IOException e) {
      if (dog.fired()) {
        throw new NodeError(
            "The "
                + op
                + " of "
                + path
                + " did not finish within "
                + seconds
                + " s on "
                + h.settings.server()
                + ": its SFTP channel was closed.");
      }
      throw new NodeError(
          "SFTP " + op + " of " + path + " on " + h.settings.server() + ": " + sftpWords(e), e);
    } finally {
      dog.stop();
      try {
        sftp.close();
      } catch (IOException | RuntimeException e) {
        // closed anyway
      }
    }
  }

  // ---- read

  private Message read(
      SftpClient sftp, Config c, Message in, NodeHost<Config> host, String path, String resultPath)
      throws IOException, NodeError {
    SftpClient.Attributes a = sftp.stat(path);
    if (a.isDirectory()) throw new NodeError(path + " is a folder; read takes a file.");
    if (!a.isRegularFile() && !a.isSymbolicLink() && a.getType() != SftpConstants.SSH_FILEXFER_TYPE_UNKNOWN) {
      throw new NodeError(path + " is not a regular file.");
    }
    long limitMib = c.sizeLimitMib() == null ? 16 : c.sizeLimitMib();
    long limit = limitMib << 20;
    long size = a.getSize();
    if (size > limit) {
      throw new NodeError(
          path
              + " is "
              + size
              + " bytes, more than the size limit of "
              + limitMib
              + " MiB; nothing was read. Raise Size limit (at most 256 MiB) to read it.");
    }
    // working memory for the whole file first: a refusal is said before anything is read
    MemoryLease lease = host.memory().reserve(MemoryEstimate.bytes(size));
    byte[] bytes = new byte[(int) size];
    int n;
    try (InputStream from = sftp.read(path, CHUNK)) {
      n = from.readNBytes(bytes, 0, bytes.length);
      // one byte more says whether the file grew since its size was read
      if (n == bytes.length && from.read() >= 0) {
        throw new NodeError(
            path
                + " grew while it was read (it was "
                + size
                + " bytes); read it again once it is complete.");
      }
    }
    if (n < bytes.length) bytes = java.util.Arrays.copyOf(bytes, n); // it shrank meanwhile
    String name = blank(c.attachment()) ? baseName(path) : c.attachment().strip();
    Attachment att = lease.attachment(name, contentType(name), bytes);
    ObjectNode result = host.json().objectNode();
    result.put("path", path);
    result.put("size", n);
    putModified(result, a.getModifyTime());
    result.put("attachment", name);
    return write(in, resultPath, result).withAttachment(att);
  }

  // ---- write

  private Message write(
      SftpClient sftp, Config c, Message in, NodeHost<Config> host, String path, String resultPath)
      throws IOException, NodeError {
    String mode = blank(c.mode()) ? "replace" : c.mode().strip();
    InputStream body;
    long size;
    if (!blank(c.attachment())) {
      Attachment att = in.attachments().get(c.attachment().strip());
      if (att == null) {
        throw new NodeError("The message has no attachment named " + c.attachment().strip() + ".");
      }
      body = att.openStream();
      size = att.size();
    } else {
      String contentPath = blank(c.content()) ? "payload" : c.content();
      JsonNode v;
      try {
        v = Path.parse(contentPath).read(in);
      } catch (IllegalArgumentException e) {
        throw new NodeError("Bad Content path: " + Why.of(e), e);
      }
      if (v == null || v.isMissingNode()) {
        throw new NodeError("The message has nothing at " + contentPath + " to write.");
      }
      String text = v.isString() ? v.asString() : v.toString();
      Charset cs = SshCommand.charset(c.encoding());
      host.memory().reserve(MemoryEstimate.bytes((long) text.length() * 4));
      byte[] b = text.getBytes(cs);
      body = new java.io.ByteArrayInputStream(b);
      size = b.length;
    }
    ObjectNode result = host.json().objectNode();
    result.put("path", path);
    result.put("mode", mode);
    try (InputStream from = body) {
      switch (mode) {
        case "replace" -> replace(sftp, path, from);
        case "create-new" -> {
          try (java.io.OutputStream out =
              sftp.write(
                  path,
                  CHUNK,
                  SftpClient.OpenMode.Write,
                  SftpClient.OpenMode.Create,
                  SftpClient.OpenMode.Exclusive)) {
            from.transferTo(out);
          } catch (SftpException e) {
            if (exists(sftp, path)) {
              throw new NodeError(path + " exists already; create-new writes only new files.");
            }
            throw e;
          }
        }
        case "append" -> {
          long at = 0;
          try {
            at = sftp.stat(path).getSize();
          } catch (SftpException e) {
            if (!missing(e)) throw e;
          }
          try (SftpClient.CloseableHandle h =
              sftp.open(
                  path,
                  EnumSet.of(
                      SftpClient.OpenMode.Write,
                      SftpClient.OpenMode.Append,
                      SftpClient.OpenMode.Create))) {
            copy(sftp, h, at, from);
          }
        }
        default -> throw new NodeError("Unknown mode: " + mode);
      }
    }
    result.put("size", size);
    return write(in, resultPath, result);
  }

  /**
   * Writes beside the file and renames it into place: a failed write leaves the old file as it was
   * and the temporary file is removed.
   */
  private static void replace(SftpClient sftp, String path, InputStream from)
      throws IOException, NodeError {
    String temp = tempBeside(path);
    boolean placed = false;
    try {
      try (java.io.OutputStream out =
          sftp.write(
              temp,
              CHUNK,
              SftpClient.OpenMode.Write,
              SftpClient.OpenMode.Create,
              SftpClient.OpenMode.Exclusive)) {
        from.transferTo(out);
      }
      OpenSSHPosixRenameExtension posix = sftp.getExtension(OpenSSHPosixRenameExtension.class);
      if (posix != null && posix.isSupported()) {
        posix.posixRename(temp, path);
      } else if (sftp.getVersion() >= SftpConstants.SFTP_V5) {
        sftp.rename(temp, path, SftpClient.CopyMode.Overwrite, SftpClient.CopyMode.Atomic);
      } else {
        // SFTP 3 without posix-rename cannot rename over a file: the old one goes just before
        try {
          sftp.remove(path);
        } catch (SftpException e) {
          if (!missing(e)) throw e;
        }
        sftp.rename(temp, path);
      }
      placed = true;
    } finally {
      if (!placed) {
        try {
          sftp.remove(temp);
        } catch (IOException | RuntimeException e) {
          // gone already, or the connection is: nothing more to do
        }
      }
    }
  }

  /** A hidden name beside the file, unique to this write. */
  static String tempBeside(String path) {
    int slash = path.lastIndexOf('/');
    String dir = slash < 0 ? "" : path.substring(0, slash + 1);
    String name = slash < 0 ? path : path.substring(slash + 1);
    return dir + "." + name + ".modcron-" + UUID.randomUUID().toString().substring(0, 8) + ".tmp";
  }

  private static void copy(SftpClient sftp, SftpClient.Handle h, long at, InputStream from)
      throws IOException {
    byte[] buf = new byte[CHUNK];
    long offset = at;
    int r;
    while ((r = from.read(buf)) > 0) {
      sftp.write(h, offset, buf, 0, r);
      offset += r;
    }
  }

  // ---- list

  private Message list(
      SftpClient sftp, Config c, Message in, NodeHost<Config> host, String path, String resultPath)
      throws IOException, NodeError {
    PathMatcher match = null;
    if (!blank(c.pattern())) {
      try {
        match = FileSystems.getDefault().getPathMatcher("glob:" + c.pattern().strip());
      } catch (IllegalArgumentException e) {
        throw new NodeError("Bad Pattern: " + Why.of(e));
      }
    }
    // working memory grows a thousand entries at a time
    MemoryLease lease = host.memory().reserve(MemoryEstimate.rows(1000, 100));
    ArrayNode out = host.json().arrayNode();
    int seen = 0;
    for (SftpClient.DirEntry e : sftp.readDir(path)) {
      String name = e.getFilename();
      if (name.equals(".") || name.equals("..")) continue;
      if (++seen > MAX_ENTRIES) {
        throw new NodeError(
            path
                + " has more than "
                + MAX_ENTRIES
                + " entries; list gives at most "
                + MAX_ENTRIES
                + ". List a smaller folder.");
      }
      if (seen % 1000 == 0) lease.grow(MemoryEstimate.rows(1000, 100));
      if (match != null && !match.matches(java.nio.file.Path.of(name))) continue;
      SftpClient.Attributes a = e.getAttributes();
      ObjectNode o = out.addObject();
      o.put("name", name);
      o.put("size", a.getSize());
      putModified(o, a.getModifyTime());
      o.put(
          "kind",
          a.isDirectory()
              ? "folder"
              : a.isSymbolicLink() ? "link" : a.isRegularFile() ? "file" : "other");
    }
    return write(in, resultPath, out);
  }

  // ---- delete, rename, mkdir

  private Message delete(
      SftpClient sftp, Config c, Message in, NodeHost<Config> host, String path, String resultPath)
      throws IOException, NodeError {
    ObjectNode result = host.json().objectNode();
    result.put("path", path);
    SftpClient.Attributes a;
    try {
      a = sftp.lstat(path);
    } catch (SftpException e) {
      if (!missing(e)) throw e;
      if (!Boolean.TRUE.equals(c.missingIsFine())) {
        throw new NodeError(path + " is not there; nothing was deleted.");
      }
      result.put("deleted", false);
      return write(in, resultPath, result);
    }
    if (a.isDirectory()) sftp.rmdir(path);
    else sftp.remove(path);
    result.put("deleted", true);
    return write(in, resultPath, result);
  }

  private Message rename(
      SftpClient sftp,
      Config c,
      Message in,
      NodeHost<Config> host,
      String path,
      String to,
      String resultPath)
      throws IOException, NodeError {
    if (blank(to)) throw new NodeError("To is empty: give the new path.");
    ObjectNode result = host.json().objectNode();
    result.put("path", path);
    result.put("to", to);
    if (!exists(sftp, path)) {
      if (!Boolean.TRUE.equals(c.missingIsFine())) {
        throw new NodeError(path + " is not there; nothing was renamed.");
      }
      result.put("renamed", false);
      return write(in, resultPath, result);
    }
    if (exists(sftp, to)) {
      throw new NodeError(to + " exists already; nothing was renamed.");
    }
    sftp.rename(path, to);
    result.put("renamed", true);
    return write(in, resultPath, result);
  }

  private Message mkdir(
      SftpClient sftp, Config c, Message in, NodeHost<Config> host, String path, String resultPath)
      throws IOException, NodeError {
    ObjectNode result = host.json().objectNode();
    result.put("path", path);
    boolean parents = Boolean.TRUE.equals(c.parents());
    if (!parents) {
      if (exists(sftp, path)) throw new NodeError(path + " exists already.");
      try {
        sftp.mkdir(path);
      } catch (SftpException e) {
        if (missing(e)) {
          throw new NodeError(
              "The folder above " + path + " is not there; turn on Parents to make it too.");
        }
        throw e;
      }
      result.put("created", true);
      return write(in, resultPath, result);
    }
    boolean created = false;
    StringBuilder at = new StringBuilder(path.startsWith("/") ? "/" : "");
    for (String part : path.split("/")) {
      if (part.isEmpty()) continue;
      if (at.length() > 0 && at.charAt(at.length() - 1) != '/') at.append('/');
      at.append(part);
      String now = at.toString();
      SftpClient.Attributes a = null;
      try {
        a = sftp.stat(now);
      } catch (SftpException e) {
        if (!missing(e)) throw e;
      }
      if (a == null) {
        sftp.mkdir(now);
        created = true;
      } else if (!a.isDirectory()) {
        throw new NodeError(now + " is there, but it is a file, not a folder.");
      }
    }
    result.put("created", created);
    return write(in, resultPath, result);
  }

  // ---- simulate

  private Outputs simulated(
      Message in,
      NodeHost<Config> host,
      SshNodes.Held h,
      String op,
      String path,
      String to,
      String resultPath)
      throws NodeError {
    Config c = host.config();
    ObjectNode preview = host.json().objectNode();
    preview.put("simulated", true);
    preview.put("operation", op);
    preview.put("on", h.settings.address());
    preview.put("path", path);
    StringBuilder words = new StringBuilder("Simulated: would ").append(op).append(' ').append(path);
    if (to != null) {
      preview.put("to", to);
      words.append(" to ").append(to);
    }
    if (op.equals("write")) {
      String mode = blank(c.mode()) ? "replace" : c.mode().strip();
      preview.put("mode", mode);
      long size = writeSize(c, in);
      if (size >= 0) preview.put("size", size);
      words.append(" (").append(mode).append(size >= 0 ? ", " + size + " bytes" : "").append(')');
    }
    words.append(" on ").append(h.settings.address()).append("; nothing was sent.");
    host.log().info(words.toString());
    return Outputs.to("out", write(in, resultPath, preview));
  }

  /** The bytes a write would send, or -1 if the message does not say. */
  private static long writeSize(Config c, Message in) {
    try {
      if (!blank(c.attachment())) {
        Attachment a = in.attachments().get(c.attachment().strip());
        return a == null ? -1 : a.size();
      }
      JsonNode v = Path.parse(blank(c.content()) ? "payload" : c.content()).read(in);
      if (v == null || v.isMissingNode()) return -1;
      String text = v.isString() ? v.asString() : v.toString();
      return text.getBytes(SshCommand.charset(c.encoding())).length;
    } catch (NodeError | RuntimeException e) {
      return -1;
    }
  }

  // ---- helpers

  private static String render(String field, String template, Message in) throws NodeError {
    String s;
    try {
      s = Path.render(template, in);
    } catch (IllegalArgumentException e) {
      throw new NodeError("Bad template in " + field + ": " + Why.of(e), e);
    }
    if (s == null || s.isBlank()) {
      throw new NodeError(field + " is empty once the message is filled in.");
    }
    return s.strip();
  }

  private static Message write(Message in, String resultPath, JsonNode value) throws NodeError {
    try {
      return Path.parse(resultPath).write(in, value);
    } catch (IllegalArgumentException e) {
      throw new NodeError("Bad result path: " + Why.of(e), e);
    }
  }

  private static boolean exists(SftpClient sftp, String path) throws IOException {
    try {
      sftp.lstat(path);
      return true;
    } catch (SftpException e) {
      if (missing(e)) return false;
      throw e;
    }
  }

  static boolean missing(SftpException e) {
    return e.getStatus() == SftpConstants.SSH_FX_NO_SUCH_FILE
        || e.getStatus() == SftpConstants.SSH_FX_NO_SUCH_PATH;
  }

  /** An SFTP failure in words. */
  static String sftpWords(IOException e) {
    if (e instanceof SftpException s) {
      return switch (s.getStatus()) {
        case SftpConstants.SSH_FX_NO_SUCH_FILE, SftpConstants.SSH_FX_NO_SUCH_PATH ->
            "no such file or folder";
        case SftpConstants.SSH_FX_PERMISSION_DENIED -> "permission denied";
        case SftpConstants.SSH_FX_FILE_ALREADY_EXISTS -> "it exists already";
        case SftpConstants.SSH_FX_NO_SPACE_ON_FILESYSTEM, SftpConstants.SSH_FX_QUOTA_EXCEEDED ->
            "the server's disk or quota is full";
        case SftpConstants.SSH_FX_DIR_NOT_EMPTY -> "the folder is not empty";
        case SftpConstants.SSH_FX_NOT_A_DIRECTORY -> "a part of the path is not a folder";
        case SftpConstants.SSH_FX_WRITE_PROTECT -> "the file system is read-only";
        case SftpConstants.SSH_FX_OP_UNSUPPORTED -> "the server does not support this";
        default ->
            "the server refused it ("
                + SftpConstants.getStatusName(s.getStatus())
                + (blank(s.getMessage()) ? "" : ": " + s.getMessage())
                + ")";
      };
    }
    return Words.ofConnect(e, Duration.ofSeconds(30));
  }

  private static void putModified(ObjectNode o, FileTime t) {
    if (t == null) o.putNull("modified");
    else o.put("modified", t.toInstant().toString());
  }

  static String baseName(String path) {
    String p = path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
    int slash = p.lastIndexOf('/');
    String n = slash < 0 ? p : p.substring(slash + 1);
    return n.isEmpty() ? "file" : n;
  }

  static String contentType(String name) {
    String t = java.net.URLConnection.guessContentTypeFromName(name);
    return t == null ? "application/octet-stream" : t;
  }

  static boolean blank(String s) {
    return s == null || s.isBlank();
  }

  @Override
  public List<Problem> validate(Config c, DraftView draft) {
    List<Problem> problems = new ArrayList<>();
    SshNodes.checkService(c.service(), problems);
    String op = blank(c.operation()) ? "read" : c.operation().strip();
    if (!List.of("read", "write", "list", "delete", "rename", "mkdir").contains(op)) {
      problems.add(
          Problem.error("operation", "Choose read, write, list, delete, rename or mkdir."));
    }
    if (blank(c.path())) {
      problems.add(Problem.error("path", "A path is required."));
    } else {
      Paths.checkTemplate("path", c.path(), problems);
      SshNodes.warnOutsideInput(
          "path", c.path(), c.service(), "which file is touched", draft, problems);
    }
    if (op.equals("rename")) {
      if (blank(c.to())) {
        problems.add(Problem.error("to", "Give the new path."));
      } else {
        Paths.checkTemplate("to", c.to(), problems);
        SshNodes.warnOutsideInput("to", c.to(), c.service(), "where a file goes", draft, problems);
      }
    }
    if (op.equals("write")) {
      if (!blank(c.content()) && blank(c.attachment())) Paths.checkPath("content", c.content(), problems);
      if (!blank(c.mode()) && !List.of("replace", "create-new", "append").contains(c.mode().strip())) {
        problems.add(Problem.error("mode", "Choose replace, create-new or append."));
      }
      if (!blank(c.encoding()) && !Charset.isSupported(c.encoding().strip())) {
        problems.add(Problem.error("encoding", "Unknown encoding: " + c.encoding().strip()));
      }
    }
    if (op.equals("read")
        && c.sizeLimitMib() != null
        && (c.sizeLimitMib() < 1 || c.sizeLimitMib() > MAX_READ_MIB)) {
      problems.add(Problem.error("sizeLimitMib", "The size limit is 1 to 256 MiB."));
    }
    if (op.equals("list") && !blank(c.pattern())) {
      try {
        FileSystems.getDefault().getPathMatcher("glob:" + c.pattern().strip());
      } catch (IllegalArgumentException e) {
        problems.add(Problem.error("pattern", "Not a glob pattern: " + Why.of(e)));
      }
    }
    if (!blank(c.resultPath())) Paths.checkPath("resultPath", c.resultPath(), problems);
    SshNodes.checkSeconds("timeLimitSeconds", c.timeLimitSeconds(), MAX_SECONDS, problems);
    return problems;
  }

  /** Closes the SFTP channel when the time limit passes, which ends any call waiting on it. */
  static final class Watchdog {
    private final AtomicBoolean fired = new AtomicBoolean();
    private Thread thread;

    static Watchdog start(SftpClient sftp, int seconds) {
      Watchdog d = new Watchdog();
      d.thread =
          Thread.ofVirtual()
              .name("sftp-time-limit")
              .start(
                  () -> {
                    try {
                      Thread.sleep(seconds * 1000L);
                    } catch (InterruptedException e) {
                      return;
                    }
                    d.fired.set(true);
                    try {
                      sftp.close();
                    } catch (IOException | RuntimeException e) {
                      // closed anyway
                    }
                  });
      return d;
    }

    boolean fired() {
      return fired.get();
    }

    void stop() {
      thread.interrupt();
    }
  }
}
