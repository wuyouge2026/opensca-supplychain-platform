package com.opensca.api;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

class TmpDiagTest {
  @Test
  void diag() throws Exception {
    String tmp = System.getProperty("java.io.tmpdir");
    Path p = Path.of(tmp, "diag-" + System.nanoTime());
    String write;
    try {
      Files.createDirectory(p);
      Files.writeString(p.resolve("f.txt"), "x");
      Files.deleteIfExists(p.resolve("f.txt"));
      Files.deleteIfExists(p);
      write = "OK";
    } catch (Exception ex) {
      write = "FAIL: " + ex.getClass().getSimpleName() + ": " + ex.getMessage();
    }
    System.out.println("[DIAG] tmpdir=" + tmp + " write=" + write
        + " user=" + System.getProperty("user.name")
        + " TMP=" + System.getenv("TMP")
        + " TEMP=" + System.getenv("TEMP"));
  }
}