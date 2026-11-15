import { useQuery } from "@tanstack/react-query";
import { getProject, getProjects } from "../sdk/project";

export function useProjects() {
  return useQuery({
    queryKey: ["projects"],
    queryFn: async () => {
      const res = await getProjects();
      return res.data;
    },
  });
}

export function useProject(id: string) {
  return useQuery({
    queryKey: ["project", id],
    queryFn: async () => {
      const res = await getProject(id);
      return res.data;
    },
    enabled: !!id,
  });
}
