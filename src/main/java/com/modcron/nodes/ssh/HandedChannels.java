// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import java.io.IOException;
import java.net.SocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import org.apache.sshd.common.future.CloseFuture;
import org.apache.sshd.common.future.DefaultCloseFuture;
import org.apache.sshd.common.io.AbstractIoWriteFuture;
import org.apache.sshd.common.io.IoHandler;
import org.apache.sshd.common.io.IoService;
import org.apache.sshd.common.io.IoServiceEventListener;
import org.apache.sshd.common.io.IoSession;
import org.apache.sshd.common.io.IoWriteFuture;
import org.apache.sshd.common.util.buffer.Buffer;
import org.apache.sshd.common.util.buffer.ByteArrayBuffer;
import org.apache.sshd.server.SshServer;

/**
 * MINA SSHD's server on connections it is handed, already accepted by someone else (the engine):
 * no acceptor, no port of its own. {@link Server#serve(SocketChannel)} runs one SSH session on a
 * blocking {@link SocketChannel} until either end closes it: reads on the calling thread (a
 * virtual thread is fine), writes on whichever thread the library writes from, one at a time.
 */
final class HandedChannels {
  private HandedChannels() {}

  /** An {@link SshServer} that never binds: set it up as usual, {@link #prepare()} it, then serve channels. */
  static final class Server extends SshServer {
    /** A server with the library's defaults (ciphers, key exchanges, ...), as setUpDefaultServer. */
    static Server create() {
      return (Server) org.apache.sshd.server.ServerBuilder.builder().factory(Server::new).build();
    }

    private final Service service = new Service();
    private volatile boolean prepared;

    /** Everything {@code start()} does but bind a port. */
    synchronized void prepare() {
      if (prepared) return;
      checkConfig();
      if (getSessionFactory() == null) setSessionFactory(createSessionFactory());
      setupSessionTimeout(getSessionFactory());
      prepared = true;
    }

    @Override
    public boolean isStarted() {
      return prepared || super.isStarted();
    }

    /**
     * Runs one SSH session on this accepted channel and returns when it has ended (the client left,
     * the session was closed, or the channel failed). The channel is closed then.
     */
    void serve(SocketChannel channel) {
      prepare();
      ChannelSession s = new ChannelSession(channel, getSessionFactory(), service);
      s.run();
    }

    /**
     * Stops the server, its timer thread too: it was never started (no bind), so the library's own
     * stop would do nothing.
     */
    @Override
    public void stop(boolean immediately) throws IOException {
      boolean was;
      synchronized (this) {
        was = prepared;
        prepared = false;
      }
      if (was) {
        closeAll();
        close(immediately).await(java.time.Duration.ofSeconds(5));
      }
      super.stop(immediately);
    }

    /** Closes every session being served. */
    void closeAll() {
      for (IoSession s : service.sessions.values()) s.close(true);
    }

    /** The sessions being served now, for tests. */
    java.util.Collection<IoSession> sessions() {
      return service.sessions.values();
    }

    /** How many sessions are being served now. */
    int served() {
      return service.sessions.size();
    }
  }

  /** The {@link IoService} the sessions say they belong to: it lists them, nothing more. */
  static final class Service implements IoService {
    final Map<Long, IoSession> sessions = new ConcurrentHashMap<>();
    private volatile IoServiceEventListener listener;

    @Override
    public Map<Long, IoSession> getManagedSessions() {
      return java.util.Collections.unmodifiableMap(sessions);
    }

    @Override
    public IoServiceEventListener getIoServiceEventListener() {
      return listener;
    }

    @Override
    public void setIoServiceEventListener(IoServiceEventListener listener) {
      this.listener = listener;
    }

    @Override
    public CloseFuture close(boolean immediately) {
      for (IoSession s : sessions.values()) s.close(immediately);
      DefaultCloseFuture f = new DefaultCloseFuture(this, null);
      f.setClosed();
      return f;
    }

    @Override
    public void addCloseFutureListener(org.apache.sshd.common.future.SshFutureListener<CloseFuture> l) {}

    @Override
    public void removeCloseFutureListener(org.apache.sshd.common.future.SshFutureListener<CloseFuture> l) {}

    @Override
    public boolean isClosed() {
      return false;
    }

    @Override
    public boolean isClosing() {
      return false;
    }
  }

  /** One SSH connection's I/O on a blocking channel. */
  static final class ChannelSession implements IoSession {
    private static final AtomicLong IDS = new AtomicLong();

    private final long id = IDS.incrementAndGet();
    private final SocketChannel channel;
    private final IoHandler handler;
    private final Service service;
    private final Map<Object, Object> attributes = new ConcurrentHashMap<>();
    private final ReentrantLock writing = new ReentrantLock();
    private final ReentrantLock reading = new ReentrantLock();
    private final Condition resumed = reading.newCondition();
    private final AtomicBoolean closed = new AtomicBoolean();
    private final DefaultCloseFuture closeFuture;
    private final SocketAddress remote;
    private final SocketAddress local;
    private boolean suspended;

    ChannelSession(SocketChannel channel, IoHandler handler, Service service) {
      this.channel = channel;
      this.handler = handler;
      this.service = service;
      this.closeFuture = new DefaultCloseFuture(this, null);
      SocketAddress r = null;
      SocketAddress l = null;
      try {
        r = channel.getRemoteAddress();
        l = channel.getLocalAddress();
      } catch (IOException e) {
        // left unknown
      }
      remote = r;
      local = l;
    }

    /** Reads until the end, handing each read to the SSH session. */
    void run() {
      service.sessions.put(id, this);
      try {
        handler.sessionCreated(this);
        ByteBuffer buf = ByteBuffer.allocate(32 * 1024);
        while (!closed.get()) {
          awaitResumed();
          if (!channel.isOpen()) break; // closed by the engine while suspended
          buf.clear();
          int n = channel.read(buf);
          if (n < 0) break;
          if (n == 0) continue;
          handler.messageReceived(this, new ByteArrayBuffer(buf.array(), 0, n));
        }
      } catch (Exception e) {
        if (!closed.get()) {
          try {
            handler.exceptionCaught(this, e);
          } catch (Exception ignored) {
            // closing anyway
          }
        }
      } finally {
        close(true);
      }
    }

    /**
     * Waits while reading is suspended, woken by {@link #resumeRead} and by this session's own
     * {@link #close}. The node's stop closes its sessions that way (SshListener.close), and every
     * engine path that closes the channels (stop, disable, reset, shutdown) also stops the node.
     * Neither a {@link SocketChannel} nor the engine's AcceptedConnection says when someone else
     * closed the channel, so the wait also looks at the channel every 100 ms: a safety net for a
     * close nobody told this session about, costing nothing while reading is not suspended.
     */
    private void awaitResumed() throws InterruptedException {
      reading.lock();
      try {
        while (suspended && !closed.get() && channel.isOpen()) {
          resumed.await(100, java.util.concurrent.TimeUnit.MILLISECONDS);
        }
      } finally {
        reading.unlock();
      }
    }

    @Override
    public IoWriteFuture writeBuffer(Buffer buffer) throws IOException {
      ByteBuffer b = ByteBuffer.wrap(buffer.array(), buffer.rpos(), buffer.available());
      writing.lock();
      try {
        while (b.hasRemaining()) channel.write(b); // blocking: a slow client slows the writer
      } catch (IOException e) {
        close(true);
        return AbstractIoWriteFuture.fulfilled(this, e);
      } finally {
        writing.unlock();
      }
      return AbstractIoWriteFuture.fulfilled(this, Boolean.TRUE);
    }

    @Override
    public CloseFuture close(boolean immediately) {
      if (closed.compareAndSet(false, true)) {
        try {
          channel.close();
        } catch (IOException e) {
          // closed anyway
        }
        reading.lock();
        try {
          resumed.signalAll();
        } finally {
          reading.unlock();
        }
        service.sessions.remove(id);
        try {
          handler.sessionClosed(this);
        } catch (Exception e) {
          // closed anyway
        }
        closeFuture.setClosed();
      }
      return closeFuture;
    }

    @Override
    public void suspendRead() {
      reading.lock();
      try {
        suspended = true;
      } finally {
        reading.unlock();
      }
    }

    @Override
    public void resumeRead() {
      reading.lock();
      try {
        suspended = false;
        resumed.signalAll();
      } finally {
        reading.unlock();
      }
    }

    @Override
    public void shutdownOutputStream() throws IOException {
      channel.shutdownOutput();
    }

    @Override
    public long getId() {
      return id;
    }

    @Override
    public SocketAddress getAcceptanceAddress() {
      return local;
    }

    @Override
    public SocketAddress getRemoteAddress() {
      return remote;
    }

    @Override
    public SocketAddress getLocalAddress() {
      return local;
    }

    @Override
    public Object getAttribute(Object key) {
      return attributes.get(key);
    }

    @Override
    public Object setAttribute(Object key, Object value) {
      return attributes.put(key, value);
    }

    @Override
    public Object setAttributeIfAbsent(Object key, Object value) {
      return attributes.putIfAbsent(key, value);
    }

    @Override
    public Object removeAttribute(Object key) {
      return attributes.remove(key);
    }

    @Override
    public IoService getService() {
      return service;
    }

    @Override
    public void addCloseFutureListener(org.apache.sshd.common.future.SshFutureListener<CloseFuture> l) {
      closeFuture.addListener(l);
    }

    @Override
    public void removeCloseFutureListener(org.apache.sshd.common.future.SshFutureListener<CloseFuture> l) {
      closeFuture.removeListener(l);
    }

    @Override
    public boolean isClosed() {
      return closed.get();
    }

    @Override
    public boolean isClosing() {
      return closed.get();
    }
  }
}
