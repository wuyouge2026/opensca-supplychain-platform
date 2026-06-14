import { useQuery } from "@tanstack/react-query";
import { getFindings } from "../sdk/finding";

export function useFindings(params?: any) {
  return useQuery({
    queryKey: ["findings", params],
    queryFn: async () => {
      const res = await getFindings(params);
      return res.data;
    },
  });
}
