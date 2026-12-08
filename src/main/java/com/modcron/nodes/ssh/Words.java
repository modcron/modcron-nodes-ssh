// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.UnknownHostException;
import java.nio.channels.UnresolvedAddressException;
import java.time.Duration;
import java.util.Locale;

/**
 * Failures of the SSH library in plain words. The library's own messages never reach a node's
 * words unless they are known to hold nothing but a reason (no secret is ever in them, but they can
 * be long and technical).
 */
final class Words {
  private Words() {}

  /** Why a connection could not be made or was lost. */
  static String ofConnect(Throwable e, Duration limit) {
    for (Throwable t = e; t != null; t = t.getCause()) {
      if (t instanceof UnknownHostException || t instanceof UnresolvedAddressException) {
        return "the host name does not resolve";
      }
      if (t instanceof ConnectException) return "the connection was refused";
      if (t instanceof NoRouteToHostException) return "there is no route to the host";
      if (t instanceof java.net.SocketTimeoutException
          || t instanceof java.util.concurrent.TimeoutException) {
        return "no answer within " + Math.max(1, limit.toSeconds()) + " s";
      }
    }
    String m = message(e).toLowerCase(Locale.ROOT);
    if (m.contains("timeout") || m.contains("timed out")) {
      return "no answer within " + Math.max(1, limit.toSeconds()) + " s";
    }
    if (m.contains("connection reset")) return "the connection was reset";
    if (m.contains("closed") || m.contains("eof")) return "the server closed the connection";
    if (m.contains("no resolved signatures")
        || m.contains("unable to negotiate")
        || m.contains("no matching")
        || m.contains("negotiat")) {
      return "the server and this client have no key exchange, cipher or host key type in common";
    }
    if (m.contains("protocol") || m.contains("identification")) {
      return "what answers there does not speak SSH";
    }
    return "the SSH connection failed (" + e.getClass().getSimpleName() + ")";
  }

  /** Whether the failure is in the key exchange (before signing in). */
  static boolean isKeyExchange(Throwable e) {
    String m = message(e).toLowerCase(Locale.ROOT);
    return m.contains("kex") || m.contains("negotiat") || m.contains("signature");
  }

  /** Whether the failure is a refused sign-in. */
  static boolean isAuth(Throwable e) {
    String m = message(e).toLowerCase(Locale.ROOT);
    return m.contains("auth") || m.contains("no more authentication methods");
  }

  /** The whole chain's messages, for matching only: never shown. */
  private static String message(Throwable e) {
    StringBuilder b = new StringBuilder();
    for (Throwable t = e; t != null; t = t.getCause()) {
      if (t.getMessage() != null) b.append(t.getMessage()).append(' ');
    }
    return b.toString();
  }
}
