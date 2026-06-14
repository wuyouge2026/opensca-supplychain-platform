import { useQuery } from "@tanstack/react-query";
import { getScans, getScan } from "../sdk/scan";

export function useScans() {
  return useQuery({
    queryKey: ["scans"],
    queryFn: async () => {
      const res = await getScans();
      return res.data;
    },
  });
}

export function useScan(id: string) {
  return useQuery({
    queryKey: ["scan", id],
    queryFn: async () => {
      const res = await getScan(id);
      return res.data;
    },
    enabled: !!id,
  });
}
