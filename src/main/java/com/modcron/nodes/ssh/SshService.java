// SPDX-License-Identifier: Apache-2.0
package com.modcron.nodes.ssh;

import com.modcron.node.Field;
import com.modcron.node.FieldKind;
import com.modcron.node.ServiceType;

/**
 * An SSH server and how to sign in to it: the settings SSH Command and SFTP share. Nodes whose
 * services have the same settings share one SSH connection.
 */
@ServiceType(
    id = "ssh",
    name = "SSH server",
    description =
        "An SSH server and the account to sign in with. SSH Command runs commands on it and SFTP"
            + " moves files to and from it. Nodes with the same settings share one SSH connection.",
    icon = "terminal-2")
public record SshService(
    @Field(
            label = "Host",
            required = true,
            help = "The SSH server's name or address, such as files.example.com or 10.0.0.5.")
        String host,
    @Field(label = "Port", defaultValue = "22", help = "The SSH port; 22 unless the server says otherwise.")
        Integer port,
    @Field(label = "User", required = true, help = "The account to sign in as.") String user,
    @Field(
            label = "Private key",
            kind = FieldKind.SECRET,
            help =
                "A private key to sign in with, as the text of the key file: OpenSSH (BEGIN OPENSSH"
                    + " PRIVATE KEY) or PEM (BEGIN RSA PRIVATE KEY, BEGIN EC PRIVATE KEY, BEGIN"
                    + " PRIVATE KEY). Ed25519, ECDSA and RSA keys work. Give this (or use a key"
                    + " Modcron generates), a Password, or both: the key is tried first. Kept in the server's encrypted secrets file; never shown again"
                    + " and never written to a log line, an error or a message.")
        String privateKey,
    @Field(
            label = "Passphrase",
            kind = FieldKind.SECRET,
            help = "The private key's passphrase, if it has one. Kept in the server's encrypted secrets file.")
        String passphrase,
    @Field(
            label = "Password",
            kind = FieldKind.SECRET,
            help =
                "The account's password. Give this, a Private key, or both: the key is tried"
                    + " first. Kept in the server's encrypted secrets file.")
        String password,
    @Field(
            label = "Use a key Modcron generates",
            kind = FieldKind.BOOLEAN,
            defaultValue = "false",
            help = GeneratedKeys.HELP)
        Boolean generatedKey,
    @Field(
            label = "Expected host key",
            help =
                "Optional. The server's host key, so the nodes talk to that server and no other:"
                    + " its fingerprint (SHA256:…, as ssh-keygen -lf shows it) or a known_hosts line"
                    + " (host ssh-ed25519 AAAA…). Checked exactly at every connect. Empty: the key"
                    + " the server shows at the first connect is remembered, its fingerprint"
                    + " written to the log of the node that connects first, and checked from then"
                    + " on. The key is checked when an SSH connection is made; nodes with the same"
                    + " settings share one, so a change of the server's key shows at the next new"
                    + " connection.")
        String expectedHostKey,
    @Field(
            label = "Don't check the host key",
            kind = FieldKind.BOOLEAN,
            defaultValue = "false",
            help =
                "Off by default. On accepts any host key, so anyone who can redirect the"
                    + " connection can pose as the server and receive the password and the"
                    + " commands and files.")
        Boolean dontCheckHostKey) {

  /** The port, 22 when not set. */
  int portOrDefault() {
    return port == null ? 22 : port;
  }

  /** Where it connects to, as people write it: {@code host:port}. */
  String address() {
    String h = host == null ? "" : host.strip();
    return (h.contains(":") ? "[" + h + "]" : h) + ":" + portOrDefault();
  }

  /** Without the secrets: for anything printed. */
  @Override
  public String toString() {
    return "SshService[host="
        + host
        + ", port="
        + portOrDefault()
        + ", user="
        + user
        + ", privateKey="
        + (blank(privateKey) ? "none" : "set")
        + ", passphrase="
        + (blank(passphrase) ? "none" : "set")
        + ", password="
        + (blank(password) ? "none" : "set")
        + ", generatedKey="
        + Boolean.TRUE.equals(generatedKey)
        + ", expectedHostKey="
        + expectedHostKey
        + ", dontCheckHostKey="
        + Boolean.TRUE.equals(dontCheckHostKey)
        + "]";
  }

  static boolean blank(String s) {
    return s == null || s.isBlank();
  }
}
