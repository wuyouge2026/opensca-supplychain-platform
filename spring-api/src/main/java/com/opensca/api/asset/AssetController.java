package com.opensca.api.asset;

import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/assets")
public class AssetController {
  private final AssetService assetService;

  public AssetController(AssetService assetService) {
    this.assetService = assetService;
  }

  @GetMapping
  public List<AssetDto> list() {
    return assetService.listAssets();
  }

  @GetMapping("/{id}")
  public AssetDto get(@PathVariable long id) {
    return assetService.getAsset(id);
  }
}
