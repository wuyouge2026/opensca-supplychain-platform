package com.opensca.api.sbom;

import java.util.List;
import org.springframework.core.io.InputStreamResource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/sbom")
public class SbomController {
  private final SbomService sbomService;

  public SbomController(SbomService sbomService) {
    this.sbomService = sbomService;
  }

  @GetMapping
  public List<SbomDto> list(
      @RequestParam(required = false) Long projectId,
      @RequestParam(required = false) Long scanTaskId) {
    return sbomService.listSboms(projectId, scanTaskId);
  }

  @GetMapping("/{id}")
  public SbomDto get(@PathVariable long id) {
    return sbomService.getSbom(id);
  }

  @GetMapping("/{id}/download")
  public ResponseEntity<InputStreamResource> download(@PathVariable long id) {
    SbomService.SbomDownload download = sbomService.openDownload(id);
    String fileName = "opensca-sbom-" + id;
    String ext = switch (download.sbom().format()) {
      case "cyclonedx" -> ".json";
      case "json" -> ".json";
      default -> ".json";
    };
    return ResponseEntity.ok()
        .contentType(download.mediaType())
        .contentLength(download.contentLength())
        .header(HttpHeaders.CONTENT_DISPOSITION,
            ContentDisposition.attachment()
                .filename(fileName + ext, java.nio.charset.StandardCharsets.UTF_8)
                .build().toString())
        .body(download.resource());
  }
}
