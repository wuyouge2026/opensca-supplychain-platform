import request from "./request";

export const createReview = (id: string, data: any) =>
  request.post(`/findings/${id}/review`, data);
export const getReviews = () => request.get("/reviews");
export const getReview = (id: string) => request.get(`/reviews/${id}`);
