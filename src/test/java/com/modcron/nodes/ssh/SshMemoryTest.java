// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import static org.assertj.core.api.Assertions.assertThat;

import com.modcron.node.ConnectionLease;
import com.modcron.node.ConnectionNeed;
import com.modcron.node.NodeError;
import java.lang.management.ManagementFactory;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * What an open SSH connection holds, measured: the heap and the platform threads of 20 idle
 * connections that have each run a command, against what {@link ConnectionNeed} declares.
 */
class SshMemoryTest {
  static final int N = 20;

  @Test
  void anOpenSshConnectionHoldsNoMoreThanItDeclares() throws Exception {
    Path data = TestServer.tempFolder("data");
    try (TestServer server = new TestServer(TestServer.tempFolder("files"))) {
      server.anyUser = true;
      settle();
      long heapBefore = heap();
      List<SshConnections.Link> links = new ArrayList<>();
      for (int i = 0; i < N; i++) {
        SshConnections.Settings s =
            SshConnections.Settings.of(
                new SshService("127.0.0.1", server.port(), "user-" + i, null, null, TestServer.PASSWORD, false, null, false));
        SshConnections.Link l = SshConnections.attach(s, side(data));
        var session = l.session(Duration.ofSeconds(20));
        var ch = session.createExecChannel("echo hi");
        ch.open().verify(Duration.ofSeconds(10));
        ch.waitFor(java.util.EnumSet.of(org.apache.sshd.client.channel.ClientChannelEvent.CLOSED), 10_000);
        links.add(l);
      }
      settle();
      long perConnection = (heap() - heapBefore) / N;
      System.out.println(
          "SSHMEMORY per connection (with the test server's side of it): " + perConnection + " bytes");
      long clientThreads =
          Thread.getAllStackTraces().keySet().stream()
              .filter(t -> !t.isVirtual() && t.getName().startsWith("sshd-SshClient"))
              .count();
      assertThat(clientThreads).isLessThanOrEqualTo((long) N * SshConnections.CONNECTION_THREADS);
      assertThat(perConnection).isLessThanOrEqualTo(SshConnections.CONNECTION_BYTES);
      links.forEach(SshConnections.Link::close);
    }
  }

  static SshConnections.NodeSide side(Path folder) {
    return new SshConnections.NodeSide() {
      @Override
      public ConnectionLease open(ConnectionNeed need) {
        throw new UnsupportedOperationException();
      }

      @Override
      public HostKeys.Store store() throws NodeError {
        return HostKeys.Store.in(folder);
      }

      @Override
      public void info(String line) {}

      @Override
      public void warn(String line) {}

      @Override
      public void alarm(String text) {}

      @Override
      public void clearAlarm() {}
    };
  }

  static void settle() throws InterruptedException {
    for (int i = 0; i < 5; i++) {
      System.gc();
      Thread.sleep(100);
    }
  }

  static long heap() {
    return ManagementFactory.getMemoryMXBean().getHeapMemoryUsage().getUsed();
  }
}
