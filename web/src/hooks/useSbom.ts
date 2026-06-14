import { useQuery } from "@tanstack/react-query";
import { getSboms, getSbom, compareSbom } from "../sdk/sbom";

export function useSboms() {
  return useQuery({
    queryKey: ["sboms"],
    queryFn: async () => {
      const res = await getSboms();
      return res.data;
    },
  });
}

export function useSbom(id: string) {
  return useQuery({
    queryKey: ["sbom", id],
    queryFn: async () => {
      const res = await getSbom(id);
      return res.data;
    },
    enabled: !!id,
  });
}

export function useSbomCompare(base: string, target: string) {
  return useQuery({
    queryKey: ["sbom-diff", base, target],
    queryFn: async () => {
      const res = await compareSbom(base, target);
      return res.data;
    },
    enabled: !!base && !!target,
  });
}
