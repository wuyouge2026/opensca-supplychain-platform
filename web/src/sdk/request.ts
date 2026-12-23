import axios from "axios";

const request = axios.create({
  baseURL: import.meta.env.VITE_API_URL || "/api",
  timeout: 30000,
});

request.interceptors.request.use((config) => {
  const token = localStorage.getItem("token");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  // 服务端会话客户上下文（activeCustomerId 由顶栏客户切换器写入；请求层统一透传）
  const customerId = localStorage.getItem("activeCustomerId");
  if (customerId) {
    config.headers["X-OpenSCA-Customer-Id"] = customerId;
  }
  return config;
});

request.interceptors.response.use(
  (res) => res,
  (err) => {
    // /auth/login 的 401 是“用户名或密码错误”：不能整页重载，否则登录页拿不到错误提示
    const url = err.config?.url || "";
    if (err.response?.status === 401 && !url.includes("/auth/login")) {
      localStorage.removeItem("token");
      localStorage.removeItem("user");
      localStorage.removeItem("activeCustomerId");
      window.location.href = "/login";
    }
    return Promise.reject(err);
  }
);

export default request;
