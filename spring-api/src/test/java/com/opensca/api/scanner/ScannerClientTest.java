package com.opensca.api.scanner;

import com.opensca.api.config.AppProperties;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.web.client.RestClient;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ScannerClientTest {
  @Test
  void createTaskShouldPostJson() {
    RestClient restClient = mock(RestClient.class, org.mockito.Answers.RETURNS_DEEP_STUBS);
    AppProperties properties = new AppProperties();
    properties.getScanner().setBaseUrl("http://scanner:8000/api/internal/scanner");
    when(restClient.post().uri(anyString()).contentType(any()).body(any()).retrieve().body(ScannerClient.ScannerTaskResponse.class))
        .thenReturn(new ScannerClient.ScannerTaskResponse("biz-1", "scan-1", "queued", "任务已接收", 1));

    ScannerClient client = new ScannerClient(restClient, properties);
    client.createTask(new ScannerClient.ScannerTaskRequest(
        "biz-1",
        "1",
        "Demo",
        "uploads/biz-1/sample.txt",
        "results/biz-1",
        "default",
        List.of("json"),
        "sample.txt",
        "http://spring/api/internal/scanner/callback",
        "",
        false,
        true,
        true,
        true,
        true,
        true,
        "/usr/local/bin/trivy",
        "fs",
        "/usr/local/bin/semgrep",
        "auto",
        "/usr/local/bin/osv-scanner"));

    verify(restClient.post()).uri("http://scanner:8000/api/internal/scanner/tasks");
  }
}
