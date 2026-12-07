// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.lang.ref.WeakReference;
import java.lang.reflect.Proxy;
import java.net.URL;
import java.net.URLClassLoader;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Replacing the plugin on a running server must free the old plugin's class loader. The loader is
 * built as the server builds one (the plugin's own classes and libraries first, the Node API,
 * Jackson and the JDK from the host). Each round attaches to an SSH connection, runs a command
 * and lets go, twice, on a worker thread of its own, as nodes would; after the rounds and a few
 * collections no old loader may be reachable: the SSH client's threads have ended.
 */
class PluginUnloadTest {

  static final class PluginLoader extends URLClassLoader {
    private static final List<String> HOST =
        List.of(
            "java.",
            "javax.",
            "jdk.",
            "sun.",
            "com.modcron.node.",
            "com.modcron.testing.",
            "com.modcron.engine.",
            "tools.jackson.",
            "com.fasterxml.",
            "org.junit.",
            "org.assertj.",
            "org.opentest4j.");

    PluginLoader(URL[] urls) {
      super(urls, PluginUnloadTest.class.getClassLoader());
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
      if (HOST.stream().anyMatch(name::startsWith)) {
        return super.loadClass(name, resolve);
      }
      synchronized (getClassLoadingLock(name)) {
        Class<?> c = findLoadedClass(name);
        if (c == null) {
          try {
            c = findClass(name);
          } catch (ClassNotFoundException e) {
            return super.loadClass(name, resolve);
          }
        }
        if (resolve) {
          resolveClass(c);
        }
        return c;
      }
    }
  }

  static URL[] pluginClasspath() throws Exception {
    List<URL> urls = new ArrayList<>();
    for (String entry : System.getProperty("java.class.path").split(File.pathSeparator)) {
      if (entry.endsWith("test-classes") || entry.endsWith("test-classes/")) {
        continue;
      }
      urls.add(new File(entry).toURI().toURL());
    }
    return urls.toArray(new URL[0]);
  }

  /**
   * One node's life in the plugin's own class loader: attach to the SSH connection of a service,
   * run a command on it, and let go (as a node's stop does).
   */
  static void callOnce(ClassLoader cl, int port, java.nio.file.Path data) throws Exception {
    Class<?> service = cl.loadClass("com.modcron.nodes.ssh.SshService");
    Object svc =
        service.getDeclaredConstructors()[0].newInstance(
            "127.0.0.1", port, TestServer.USER, null, null, TestServer.PASSWORD, false, null, false);
    Class<?> conns = cl.loadClass("com.modcron.nodes.ssh.SshConnections");
    Class<?> settings = cl.loadClass("com.modcron.nodes.ssh.SshConnections$Settings");
    Class<?> side = cl.loadClass("com.modcron.nodes.ssh.SshConnections$NodeSide");
    Class<?> store = cl.loadClass("com.modcron.nodes.ssh.HostKeys$Store");
    var of = settings.getDeclaredMethod("of", service);
    of.setAccessible(true);
    Object s = of.invoke(null, svc);
    var storeIn = store.getDeclaredMethod("in", java.nio.file.Path.class);
    storeIn.setAccessible(true);
    Object nodeSide =
        Proxy.newProxyInstance(
            cl,
            new Class<?>[] {side},
            (p, m, a) ->
                switch (m.getName()) {
                  case "open" -> throw new UnsupportedOperationException();
                  case "store" -> storeIn.invoke(null, data);
                  default -> null;
                });
    var attach = conns.getDeclaredMethod("attach", settings, side);
    attach.setAccessible(true);
    Object link = attach.invoke(null, s, nodeSide);
    var sessionOf = link.getClass().getDeclaredMethod("session", Duration.class);
    sessionOf.setAccessible(true);
    Object session = sessionOf.invoke(link, Duration.ofSeconds(20));
    Class<?> clientSession = cl.loadClass("org.apache.sshd.client.session.ClientSession");
    Object channel = clientSession.getMethod("createExecChannel", String.class).invoke(session, "echo hi");
    Class<?> clientChannel = cl.loadClass("org.apache.sshd.client.channel.ClientChannel");
    Object opened = clientChannel.getMethod("open").invoke(channel);
    Class<?> verifiable = cl.loadClass("org.apache.sshd.common.future.VerifiableFuture");
    verifiable.getMethod("verify", Duration.class, cl.loadClass("org.apache.sshd.common.future.CancelOption").arrayType())
        .invoke(opened, Duration.ofSeconds(10), java.lang.reflect.Array.newInstance(cl.loadClass("org.apache.sshd.common.future.CancelOption"), 0));
    Class<?> event = cl.loadClass("org.apache.sshd.client.channel.ClientChannelEvent");
    @SuppressWarnings({"unchecked", "rawtypes"})
    Object closed = java.util.EnumSet.of((Enum) Enum.valueOf((Class) event, "CLOSED"));
    clientChannel.getMethod("waitFor", java.util.Collection.class, long.class).invoke(channel, closed, 10_000L);
    var close = link.getClass().getDeclaredMethod("close");
    close.setAccessible(true);
    close.invoke(link);
  }

  /**
   * The plugin's own SSH server, as SFTP In and SSH In run it: listen, let a client sign in with a
   * key, and stop.
   */
  static void listenOnce(ClassLoader cl) throws Exception {
    Class<?> listener = cl.loadClass("com.modcron.nodes.ssh.SshListener");
    Class<?> options = cl.loadClass("com.modcron.nodes.ssh.SshListener$Options");
    Class<?> side = cl.loadClass("com.modcron.nodes.ssh.SshListener$Side");
    Class<?> allowed = cl.loadClass("com.modcron.nodes.ssh.AllowedKeys");
    Class<?> keys = cl.loadClass("com.modcron.nodes.ssh.GeneratedKeys");
    var parse = allowed.getDeclaredMethod("parse", String.class);
    parse.setAccessible(true);
    Object allow = parse.invoke(null, TestKeys.publicLine("ed25519"));
    var ctor = options.getDeclaredConstructors()[0];
    ctor.setAccessible(true);
    int port = TestClient.freePort();
    Object opts = ctor.newInstance(port + "/tcp", allow, null, false, null, 2, 1);
    var newKey = keys.getDeclaredMethod("newKeyText", String.class);
    newKey.setAccessible(true);
    var parseKey = keys.getDeclaredMethod("parse", String.class, String.class);
    parseKey.setAccessible(true);
    Object hostKey = parseKey.invoke(null, newKey.invoke(null, "h"), "h");
    Object s =
        Proxy.newProxyInstance(
            cl,
            new Class<?>[] {side},
            (p, m, a) -> {
              if (m.getName().equals("open")) {
                return new com.modcron.node.ConnectionLease() {
                  public boolean take(long b) {
                    return true;
                  }

                  public void give(long b) {}

                  public void close() {}
                };
              }
              return null;
            });
    var start =
        listener.getDeclaredMethod(
            "start",
            com.modcron.node.TriggerHost.class,
            options,
            java.security.KeyPair.class,
            side,
            java.util.function.Consumer.class);
    start.setAccessible(true);
    // a stand-in for the engine: it binds, accepts and hands each connection over, as accept does
    java.nio.channels.ServerSocketChannel engine = java.nio.channels.ServerSocketChannel.open();
    engine.bind(new java.net.InetSocketAddress("127.0.0.1", port));
    com.modcron.node.SocketSource sockets =
        new com.modcron.node.SocketSource() {
          @Override
          public com.modcron.node.Registration listen(
              String socket, com.modcron.node.Framing f, com.modcron.node.SocketHandler h) {
            throw new UnsupportedOperationException();
          }

          @Override
          public com.modcron.node.Registration accept(
              String socket, com.modcron.node.SocketOptions o, com.modcron.node.ConnectionHandler h) {
            Thread.ofVirtual()
                .start(
                    () -> {
                      while (engine.isOpen()) {
                        try {
                          var c = engine.accept();
                          Thread.ofVirtual()
                              .start(
                                  () -> {
                                    try {
                                      h.accepted(
                                          new com.modcron.node.AcceptedConnection() {
                                            public com.modcron.node.SocketPeer peer() {
                                              return null;
                                            }

                                            public java.nio.channels.SocketChannel channel() {
                                              return c;
                                            }
                                          });
                                    } catch (Exception e) {
                                      // the session ended
                                    } finally {
                                      try {
                                        c.close();
                                      } catch (java.io.IOException e) {
                                        // closed anyway
                                      }
                                    }
                                  });
                        } catch (java.io.IOException e) {
                          return;
                        }
                      }
                    });
            return () -> {
              try {
                engine.close();
              } catch (java.io.IOException e) {
                // closed anyway
              }
            };
          }
        };
    Object host =
        Proxy.newProxyInstance(
            PluginUnloadTest.class.getClassLoader(),
            new Class<?>[] {com.modcron.node.TriggerHost.class},
            (p, m, a) -> m.getName().equals("sockets") ? sockets : null);
    Object l =
        start.invoke(null, host, opts, hostKey, s, (java.util.function.Consumer<Object>) server -> {});
    try (TestClient c = new TestClient();
        var session = c.signIn(port, "u", TestKeys.pair("ed25519"), null)) {
      assertThat(session.isAuthenticated()).isTrue();
    } finally {
      var close = listener.getDeclaredMethod("close");
      close.setAccessible(true);
      close.invoke(l);
    }
  }

  /** One plugin load, in its own frame so that no local variable keeps the loader alive. */
  static WeakReference<ClassLoader> round(URL[] urls, int port, java.nio.file.Path data) throws Exception {
    PluginLoader cl = new PluginLoader(urls);
    Throwable[] failure = new Throwable[1];
    Thread worker =
        new Thread(() -> {
          try {
            callOnce(cl, port, data);
            callOnce(cl, port, data);
            listenOnce(cl);
          } catch (Throwable e) {
            failure[0] = e;
          }
        });
    worker.start();
    worker.join();
    if (failure[0] != null) {
      throw new AssertionError("a call failed", failure[0]);
    }
    cl.close();
    return new WeakReference<>(cl);
  }

  @Test
  void replacingThePluginFiveTimesFreesEveryOldClassLoader() throws Exception {
    List<WeakReference<ClassLoader>> loaders = new ArrayList<>();
    try (TestServer server = new TestServer(TestServer.tempFolder("files"))) {
      java.nio.file.Path data = TestServer.tempFolder("data");
      URL[] urls = pluginClasspath();
      for (int i = 0; i < 5; i++) {
        loaders.add(round(urls, server.port(), data));
      }
      assertThat(server.commands).hasSize(10);
    }
    // up to 60 s, ending as soon as all are gone: under a heavy load threads that hold a loader
    // until they wind down get little time
    String hooksBefore = shutdownHooks();
    long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(60);
    long alive;
    do {
      System.gc();
      Thread.sleep(200);
      alive = loaders.stream().filter(r -> r.get() != null).count();
    } while (alive > 0 && System.nanoTime() < deadline);
    String held =
        alive == 0
            ? ""
            : whatHolds(loaders)
                + "\nshutdown hooks: before "
                + hooksBefore
                + "; now "
                + shutdownHooks();
    assertThat(alive).as("old plugin class loaders still reachable after 60 s; %s", held).isZero();
  }

  /**
   * On failure: the live threads tied to a loader still reachable (their context class loader, or
   * their own class, from it), with their top frames, and a heap dump in target/ to read the rest.
   */
  static String whatHolds(List<WeakReference<ClassLoader>> loaders) {
    java.util.Set<ClassLoader> alive =
        java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
    for (WeakReference<ClassLoader> r : loaders) {
      ClassLoader l = r.get();
      if (l != null) alive.add(l);
    }
    StringBuilder out = new StringBuilder("threads tied to them:");
    int n = 0;
    for (var e : Thread.getAllStackTraces().entrySet()) {
      Thread t = e.getKey();
      ClassLoader ctx = t.getContextClassLoader();
      boolean tied =
          (ctx != null && alive.contains(ctx)) || alive.contains(t.getClass().getClassLoader());
      if (!tied) continue;
      n++;
      out.append("\n  ")
          .append(t.getName())
          .append(" (")
          .append(t.getState())
          .append(", context ")
          .append(ctx)
          .append(")");
      StackTraceElement[] frames = e.getValue();
      for (int k = 0; k < Math.min(8, frames.length); k++)
        out.append("\n      at ").append(frames[k]);
    }
    if (n == 0) out.append(" none (something else holds them: see the heap dump)");
    alive.clear();
    try {
      java.nio.file.Files.createDirectories(java.nio.file.Path.of("target"));
      String dump = "target/plugin-unload-" + System.currentTimeMillis() + ".hprof";
      java.lang.management.ManagementFactory.getPlatformMXBean(
              com.sun.management.HotSpotDiagnosticMXBean.class)
          .dumpHeap(dump, true);
      out.append("\nheap dump: ").append(dump);
    } catch (Exception | Error x) {
      out.append("\nno heap dump: ").append(x);
    }
    return out.toString();
  }

  /**
   * The JVM's shutdown hooks: how many, and their threads' names (a library's hook holds its class
   * loader, and a hook thread is never started, so no thread listing shows it: the dnsjava case).
   */
  @SuppressWarnings("unchecked")
  static String shutdownHooks() {
    try {
      var f = Class.forName("java.lang.ApplicationShutdownHooks").getDeclaredField("hooks");
      f.setAccessible(true);
      java.util.Map<Thread, Thread> hooks = (java.util.Map<Thread, Thread>) f.get(null);
      synchronized (Class.forName("java.lang.ApplicationShutdownHooks")) {
        return hooks.size() + " " + hooks.keySet().stream().map(Thread::getName).sorted().toList();
      }
    } catch (ReflectiveOperationException | RuntimeException e) {
      return "unknown (" + e + ")";
    }
  }
}
