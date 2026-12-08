// SPDX-License-Identifier: Apache-2.0
package org.slf4j.impl;

import org.slf4j.ILoggerFactory;
import org.slf4j.helpers.NOPLoggerFactory;
import org.slf4j.spi.LoggerFactoryBinder;

/**
 * The SSH library's logging goes nowhere: the nodes say what happened in their own words, in the
 * node log. This binder is relocated with the library's copy of SLF4J into the plugin's own
 * package, so it binds only that copy, and SLF4J does not print its "no binding" warning.
 */
public final class StaticLoggerBinder implements LoggerFactoryBinder {
  private static final StaticLoggerBinder SINGLETON = new StaticLoggerBinder();

  /** The SLF4J API version this binder is for. */
  public static String REQUESTED_API_VERSION = "1.7.36"; // read by SLF4J; not final, as it asks

  private final ILoggerFactory factory = new NOPLoggerFactory();

  private StaticLoggerBinder() {}

  public static StaticLoggerBinder getSingleton() {
    return SINGLETON;
  }

  @Override
  public ILoggerFactory getLoggerFactory() {
    return factory;
  }

  @Override
  public String getLoggerFactoryClassStr() {
    return NOPLoggerFactory.class.getName();
  }
}
