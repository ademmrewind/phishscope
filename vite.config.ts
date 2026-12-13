import { defineConfig } from "vitest/config";

// Served from https://ademmrewind.github.io/phishscope/
export default defineConfig({
  base: "/phishscope/",
  test: { environment: "node" },
});
