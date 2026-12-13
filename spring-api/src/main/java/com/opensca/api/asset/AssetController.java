package com.opensca.api.asset;

import com.opensca.api.permission.RequirePermission;
import java.util.List;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/assets")
public class AssetController {
  private final AssetService assetService;

  public AssetController(AssetService assetService) {
    this.assetService = assetService;
  }

  @GetMapping
  public List<AssetDto> list(@RequestParam(required = false) Long customerId) {
    return assetService.listAssets(customerId);
  }

  @GetMapping("/{id}")
  public AssetDto get(@PathVariable long id) {
    return assetService.getAsset(id);
  }

  @PostMapping
  @RequirePermission("asset:edit")
  public AssetDto create(@Valid @RequestBody UpsertAssetRequest request) {
    return assetService.createAsset(request);
  }

  @PutMapping("/{id}")
  @RequirePermission("asset:edit")
  public AssetDto update(@PathVariable long id, @Valid @RequestBody UpsertAssetRequest request) {
    return assetService.updateAsset(id, request);
  }

  @DeleteMapping("/{id}")
  @RequirePermission("asset:edit")
  public void delete(@PathVariable long id) {
    assetService.deleteAsset(id);
  }

  public record UpsertAssetRequest(
      Long projectId,
      @NotBlank(message = "资产名称不能为空") String name,
      String version,
      String ecosystem,
      String purl,
      String license) {}
}
