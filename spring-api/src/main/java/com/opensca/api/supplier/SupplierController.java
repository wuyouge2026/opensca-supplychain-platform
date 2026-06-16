package com.opensca.api.supplier;

import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/suppliers")
public class SupplierController {
  private final SupplierService supplierService;

  public SupplierController(SupplierService supplierService) {
    this.supplierService = supplierService;
  }

  @GetMapping
  public List<SupplierDto> list() {
    return supplierService.listSuppliers();
  }

  @GetMapping("/{id}")
  public SupplierDto get(@PathVariable long id) {
    return supplierService.getSupplier(id);
  }
}
