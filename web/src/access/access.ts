import { Permission } from "./permissions";

export function can(permissions: string[], target: Permission): boolean {
  return permissions.includes(target);
}

export function canAny(permissions: string[], targets: Permission[]): boolean {
  return targets.some((t) => permissions.includes(t));
}

export function canAll(permissions: string[], targets: Permission[]): boolean {
  return targets.every((t) => permissions.includes(t));
}

export function accessibleRoutes(permissions: string[]): string[] {
  const routeMap: Record<string, Permission[]> = {
    "/": [Permission.PROJECT_VIEW],
    "/projects": [Permission.PROJECT_VIEW],
    "/scans": [Permission.SCAN_VIEW],
    "/assets": [Permission.ASSET_VIEW],
    "/suppliers": [Permission.SUPPLIER_VIEW],
    "/sbom": [Permission.SBOM_VIEW],
    "/risks": [Permission.FINDING_VIEW],
    "/reviews": [Permission.FINDING_REVIEW],
    "/reports": [Permission.REPORT_VIEW],
    "/evidence": [Permission.REPORT_EXPORT],
    "/compliance": [Permission.COMPLIANCE_VIEW],
    "/audit": [Permission.AUDIT_VIEW],
    "/settings": [Permission.SYSTEM_ADMIN],
  };

  return Object.entries(routeMap)
    .filter(([_, perms]) => canAny(permissions, perms))
    .map(([route]) => route);
}
