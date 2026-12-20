package com.opensca.api.supplier;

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
@RequestMapping("/api/suppliers")
public class SupplierController {
  private final SupplierService supplierService;

  public SupplierController(SupplierService supplierService) {
    this.supplierService = supplierService;
  }

  @GetMapping
  public List<SupplierDto> list(@RequestParam(required = false) Long customerId) {
    return supplierService.listSuppliers(customerId);
  }

  @GetMapping("/{id}")
  public SupplierDto get(@PathVariable long id) {
    return supplierService.getSupplier(id);
  }

  @PostMapping
  @RequirePermission("supplier:edit")
  public SupplierDto create(@Valid @RequestBody UpsertSupplierRequest request) {
    return supplierService.createSupplier(request);
  }

  @PutMapping("/{id}")
  @RequirePermission("supplier:edit")
  public SupplierDto update(@PathVariable long id, @Valid @RequestBody UpsertSupplierRequest request) {
    return supplierService.updateSupplier(id, request);
  }

  @DeleteMapping("/{id}")
  @RequirePermission("supplier:edit")
  public void delete(@PathVariable long id) {
    supplierService.deleteSupplier(id);
  }

  public record UpsertSupplierRequest(
      @NotBlank(message = "供应商名称不能为空") String name,
      String code,
      String contact,
      String status) {}
}
